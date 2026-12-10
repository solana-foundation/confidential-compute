# solana-confidential-compute-sidecar

This daemon will run beside the workload inside an Intel TDX trust domain. It will hold a signing key, register that key with the verifier program from a TDX quote, and sign while the registration is live. It is an empty shell now. It will be built again when the verifier program is final.
