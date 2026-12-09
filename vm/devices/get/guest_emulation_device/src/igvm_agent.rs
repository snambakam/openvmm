// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Opt-in host agent bridge. Tokio runs on its own thread, not on the VMM executor.

use anyhow::{Context, ensure};
use futures::StreamExt;
use get_resources::ged::IgvmAgentConfig;
use guestmem::GuestMemory;
use guid::Guid;
use std::time::Duration;
use tonic::transport::Endpoint;
use zerocopy::FromZeros;

#[expect(
    unused_qualifications,
    clippy::allow_attributes,
    reason = "generated tonic bindings"
)]
mod attest {
    tonic::include_proto!("attest");
}
#[expect(
    unused_qualifications,
    clippy::allow_attributes,
    reason = "generated tonic bindings"
)]
mod gsp {
    tonic::include_proto!("gsp");
}

enum Request {
    Attest(
        attest::AttestGrpcRequest,
        mesh::OneshotSender<Result<Vec<u8>, tonic::Status>>,
    ),
    Gsp(
        gsp::GspGrpcRequest,
        mesh::OneshotSender<Result<gsp::GspGrpcResponse, tonic::Status>>,
    ),
}

pub(crate) struct Client {
    send: mesh::Sender<Request>,
    vm_id: String,
}

impl Client {
    pub(crate) fn new(config: IgvmAgentConfig) -> anyhow::Result<Self> {
        let address: std::net::SocketAddr = config.endpoint.parse()?;
        ensure!(address.ip().is_loopback(), "IGVM agent must be on loopback");
        let endpoint = Endpoint::from_shared(format!("http://{address}"))?
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(10));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (send, mut recv) = mesh::channel();
        std::thread::Builder::new()
            .name("igvm-agent".into())
            .spawn(move || {
                runtime.block_on(async move {
                    let channel = endpoint.connect_lazy();
                    let mut attest_client =
                        attest::attest_proto_client::AttestProtoClient::new(channel.clone())
                            .max_decoding_message_size(128 * 1024);
                    let mut gsp_client = gsp::gsp_proto_client::GspProtoClient::new(channel)
                        .max_decoding_message_size(4096);
                    while let Some(request) = recv.next().await {
                        match request {
                            Request::Attest(request, respond) => {
                                let result = attest_client
                                    .attest(request)
                                    .await
                                    .map(|response| response.into_inner().data);
                                respond.send(result);
                            }
                            Request::Gsp(request, respond) => {
                                let result = gsp_client
                                    .guest_state_protection(request)
                                    .await
                                    .map(tonic::Response::into_inner);
                                respond.send(result);
                            }
                        }
                    }
                });
            })?;
        Ok(Self {
            send,
            vm_id: config.vm_id.to_string(),
        })
    }

    pub(crate) async fn attest(
        &self,
        request: &get_protocol::IgvmAttestRequest,
    ) -> anyhow::Result<Vec<u8>> {
        validate_attestation_request(request)?;
        let (send, recv) = mesh::oneshot();
        self.send.send(Request::Attest(
            attest::AttestGrpcRequest {
                vm_id: self.vm_id.clone(),
                vm_name: self.vm_id.clone(),
                request_id: Guid::new_random().to_string(),
                report_data: request.report[..request.report_length as usize].to_vec(),
                agent_data: request.agent_data[..request.agent_data_length as usize].to_vec(),
            },
            send,
        ));
        let payload = recv
            .await
            .context("IGVM agent worker stopped")?
            .context("attestation RPC")?;
        ensure!(
            payload.len() <= request.number_gpa as usize * 4096,
            "agent attestation response exceeds shared GPA capacity"
        );
        Ok(payload)
    }

    pub(crate) async fn gsp(
        &self,
        request: &get_protocol::GuestStateProtectionRequest,
    ) -> anyhow::Result<get_protocol::GuestStateProtectionResponse> {
        let new_gsp = request
            .new_gsp
            .buffer
            .get(..request.new_gsp.length as usize)
            .context("invalid new GSP length")?;
        let mut encrypted_gsp = Vec::new();
        for cipher in &request.encrypted_gsp {
            let data = cipher
                .buffer
                .get(..cipher.length as usize)
                .context("invalid encrypted GSP length")?;
            encrypted_gsp.push(gsp::GspCipher {
                data: data.to_vec(),
            });
        }
        let (send, recv) = mesh::oneshot();
        self.send.send(Request::Gsp(
            gsp::GspGrpcRequest {
                vm_id: self.vm_id.clone(),
                vm_name: self.vm_id.clone(),
                request: Some(gsp::GspRequestInfo {
                    new_gsp: Some(gsp::GspClear {
                        data: new_gsp.to_vec(),
                    }),
                    encrypted_gsp,
                    supported_status_flags: request.extended_status_support_flags.into(),
                }),
            },
            send,
        ));
        decode_gsp_response(
            recv.await
                .context("IGVM agent worker stopped")?
                .context("GSP RPC")?,
        )
    }
}

fn validate_attestation_request(request: &get_protocol::IgvmAttestRequest) -> anyhow::Result<()> {
    ensure!(
        request.number_gpa > 0 && request.number_gpa as usize <= request.shared_gpa.len(),
        "invalid shared GPA count"
    );
    ensure!(
        request.agent_data_length as usize <= request.agent_data.len()
            && request.report_length as usize <= request.report.len(),
        "invalid attestation request lengths"
    );
    ensure!(
        request.shared_gpa[..request.number_gpa as usize]
            .iter()
            .all(|gpa| gpa.is_multiple_of(4096)),
        "unaligned shared GPA"
    );
    Ok(())
}

pub(crate) fn write_attestation_response(
    memory: &GuestMemory,
    request: &get_protocol::IgvmAttestRequest,
    payload: &[u8],
) -> anyhow::Result<()> {
    validate_attestation_request(request)?;
    ensure!(
        payload.len() <= request.number_gpa as usize * 4096,
        "attestation response exceeds shared GPA capacity"
    );
    for (page, data) in request.shared_gpa.iter().zip(payload.chunks(4096)) {
        memory.write_at(*page, data)?;
    }
    Ok(())
}

fn decode_gsp_response(
    response: gsp::GspGrpcResponse,
) -> anyhow::Result<get_protocol::GuestStateProtectionResponse> {
    let response = response.response.context("missing GSP response")?;
    let cipher = response.encrypted_gsp.context("missing encrypted GSP")?;
    let mut result = get_protocol::GuestStateProtectionResponse::new_zeroed();
    result.message_header =
        get_protocol::HeaderGeneric::new(get_protocol::HostRequests::GUEST_STATE_PROTECTION);
    ensure!(
        cipher.data.len() <= result.encrypted_gsp.buffer.len(),
        "oversized encrypted GSP response"
    );
    ensure!(
        response.decrypted_gsp.len() == result.decrypted_gsp.len(),
        "invalid decrypted GSP entry count"
    );
    result.encrypted_gsp.length = cipher.data.len() as u32;
    result.encrypted_gsp.buffer[..cipher.data.len()].copy_from_slice(&cipher.data);
    for (source, target) in response.decrypted_gsp.iter().zip(&mut result.decrypted_gsp) {
        ensure!(
            source.data.len() <= target.buffer.len(),
            "oversized decrypted GSP response"
        );
        target.length = source.data.len() as u32;
        target.buffer[..source.data.len()].copy_from_slice(&source.data);
    }
    result.extended_status_flags = response.response_status_flags.into();
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scatters_attestation_response_and_rejects_oversize_or_invalid_pages() {
        let memory = GuestMemory::allocate(4 * 4096);
        let mut request = get_protocol::IgvmAttestRequest::new_zeroed();
        request.number_gpa = 2;
        request.shared_gpa[0] = 4096;
        request.shared_gpa[1] = 3 * 4096;
        let payload = vec![0x5a; 5000];
        write_attestation_response(&memory, &request, &payload).unwrap();
        let mut first = vec![0; 4096];
        let mut second = vec![0; 904];
        memory.read_at(4096, &mut first).unwrap();
        memory.read_at(3 * 4096, &mut second).unwrap();
        assert_eq!([first, second].concat(), payload);
        assert!(write_attestation_response(&memory, &request, &vec![0; 8193]).is_err());
        request.number_gpa = 0;
        assert!(write_attestation_response(&memory, &request, &[]).is_err());
        request.number_gpa = 17;
        assert!(write_attestation_response(&memory, &request, &[]).is_err());
        request.number_gpa = 1;
        request.shared_gpa[0] = 1;
        assert!(write_attestation_response(&memory, &request, &[1]).is_err());
    }

    #[test]
    fn rejects_missing_or_oversized_gsp_response() {
        assert!(decode_gsp_response(gsp::GspGrpcResponse { response: None }).is_err());
        let mut response = gsp::GspResponseInfo {
            encrypted_gsp: Some(gsp::GspCipher { data: vec![0; 513] }),
            decrypted_gsp: vec![gsp::GspClear { data: vec![] }; 2],
            response_status_flags: 0,
        };
        assert!(
            decode_gsp_response(gsp::GspGrpcResponse {
                response: Some(response.clone())
            })
            .is_err()
        );
        response.encrypted_gsp.as_mut().unwrap().data = vec![1];
        response.decrypted_gsp[0].data = vec![0; 65];
        assert!(
            decode_gsp_response(gsp::GspGrpcResponse {
                response: Some(response)
            })
            .is_err()
        );
    }

    #[test]
    #[ignore = "requires IGVM_AGENT_TEST_BINARY; run the top-level test-igvm-agent-bridge target"]
    fn talks_to_linux_agent_and_fails_closed_when_it_stops() {
        use openhcl_attestation_protocol::igvm_attest::get::{
            IgvmAttestAkCertResponseHeader, IgvmAttestReportType, IgvmAttestRequestBase,
            IgvmAttestRequestType, IgvmAttestRequestVersion, IgvmAttestResponseVersion,
            IgvmCapabilityBitMap,
            runtime_claims::{
                AttestationTpmVersion, AttestationVmConfig, HardwareSealingPolicy, RsaJwk,
                RuntimeClaims,
            },
        };
        use std::{
            net::{TcpListener, TcpStream},
            process::{Child, Command, Stdio},
        };
        use zerocopy::{FromBytes, IntoBytes};

        struct AgentProcess(Child);
        impl Drop for AgentProcess {
            fn drop(&mut self) {
                if self.0.try_wait().unwrap().is_none() {
                    self.0.kill().unwrap();
                }
                self.0.wait().unwrap();
            }
        }

        let binary = std::env::var("IGVM_AGENT_TEST_BINARY").expect("build the agent first");
        let directory = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let mut process = AgentProcess(
            Command::new(binary)
                .arg("--local-backend")
                .arg("--state-dir")
                .arg(directory.path().join("state"))
                .arg("--listen")
                .arg(address.to_string())
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            assert!(
                process.0.try_wait().unwrap().is_none(),
                "agent exited before readiness"
            );
            if TcpStream::connect(address).is_ok() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "agent startup timed out"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let vm_id = Guid::new_random();
        let client = Client::new(IgvmAgentConfig {
            endpoint: address.to_string(),
            vm_id,
        })
        .unwrap();
        let mut request = get_protocol::GuestStateProtectionRequest::new_zeroed();
        request.new_gsp.length = 32;
        request.new_gsp.buffer[..32].fill(0xa5);
        let initial = futures::executor::block_on(client.gsp(&request)).unwrap();
        assert!(initial.extended_status_flags.state_refresh_request());
        assert!(initial.encrypted_gsp.length > 32);
        request.encrypted_gsp[0] = initial.encrypted_gsp;
        let restored = futures::executor::block_on(client.gsp(&request)).unwrap();
        assert_eq!(restored.decrypted_gsp[0].length, 32);
        assert_eq!(&restored.decrypted_gsp[0].buffer[..32], &[0xa5; 32]);
        assert!(!restored.extended_status_flags.state_refresh_request());
        request.encrypted_gsp[0].buffer[10] ^= 1;
        assert!(futures::executor::block_on(client.gsp(&request)).is_err());
        request.encrypted_gsp[0] = get_protocol::GspCiphertextContent::new_zeroed();
        request.new_gsp.length = 65;
        assert!(futures::executor::block_on(client.gsp(&request)).is_err());
        request.new_gsp.length = 32;

        let claims = RuntimeClaims {
            keys: vec![RsaJwk {
                kid: "HCLAkPub".into(),
                key_ops: vec!["sign".into()],
                kty: "RSA".into(),
                e: vec![1, 0, 1],
                n: vec![0xab; 256],
            }],
            vm_configuration: AttestationVmConfig {
                current_time: None,
                root_cert_thumbprint: String::new(),
                console_enabled: false,
                interactive_console_enabled: false,
                ipmi_enabled: false,
                secure_boot: false,
                tpm_enabled: true,
                tpm_version: AttestationTpmVersion::V138,
                tpm_persisted: true,
                filtered_vpci_devices_allowed: false,
                vm_unique_id: vm_id.to_string(),
                vmgs_provisioner: None,
                hardware_sealing_policy: HardwareSealingPolicy::None,
            },
            user_data: String::new(),
            akcert: None,
        };
        let claims = serde_json::to_vec(&claims).unwrap();
        let mut base = IgvmAttestRequestBase::new_zeroed();
        base.header.request_type = IgvmAttestRequestType::AK_CERT_REQUEST;
        base.request_data.report_type = IgvmAttestReportType::TVM_REPORT;
        base.request_data.version = IgvmAttestRequestVersion::VERSION_2;
        base.request_data.variable_data_size = claims.len() as u32;
        let payload = [
            base.as_bytes(),
            IgvmCapabilityBitMap::new().as_bytes(),
            &claims,
        ]
        .concat();
        let mut attest = get_protocol::IgvmAttestRequest::new_zeroed();
        attest.number_gpa = 1;
        attest.report_length = payload.len() as u32;
        attest.report[..payload.len()].copy_from_slice(&payload);
        let response = futures::executor::block_on(client.attest(&attest)).unwrap();
        let (header, certificate) =
            IgvmAttestAkCertResponseHeader::read_from_prefix(&response).unwrap();
        assert_eq!(header.version, IgvmAttestResponseVersion::VERSION_2);
        assert_eq!(header.data_size as usize, response.len());
        assert_eq!(header.error_info.error_code, 0);
        crypto::x509::X509Certificate::from_der(&certificate).unwrap();

        drop(process);
        assert!(futures::executor::block_on(client.gsp(&request)).is_err());
    }
}
