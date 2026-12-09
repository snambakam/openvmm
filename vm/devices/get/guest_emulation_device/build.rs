// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Generate the host IGVM agent's gRPC bindings.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for file in ["proto/attest.proto", "proto/gsp.proto"] {
        println!("cargo:rerun-if-changed={file}");
    }
    tonic_prost_build::configure()
        .build_server(false)
        .compile_protos(&["proto/attest.proto", "proto/gsp.proto"], &["proto"])?;
    Ok(())
}
