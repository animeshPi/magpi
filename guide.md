To run the whole program from the root folder of the project, [sudo -E env "PATH=$PATH" "HOME=$HOME" cargo run --release]
WARNING: make sure to have [rustup default stable]

# List of Cargo Installs
- cargo install bpf-linker
- cargo install cargo-generate( cargo generate https://github.com/aya-rs/aya-template )
- cargo install bindgen-cli
- cargo install aya-tool( aya-tool generate task_struct > magpi-ebpf/src/vmlinux.rs ) The command is to get ppid, for which vmlinux is needed. If the one doesn't works, then [cargo install --git https://github.com/aya-rs/aya -- aya-tool]

# System Packages
- sudo dnf install bpftool and some other build-essential packages, not sure, we'll see what's what.
- sudo dnf install sqlite
- need for protoc and protobuf-compiler

# Aya Setup
- for tracepoint name: sched_process_exec
- for tracepoint category: sched
After all that is done, all the template files will be generated in the current directory. i.e. Brewfile, Cargo.toml, some LICENSES, along with folders, like if i have magpi as the project, it'll generate magpi folder, along with two more folders, magpi-common and magpi-ebpf. along with README.md and rustfmt.toml.
- run this [cargo run --release --config 'target."cfg(all())".runner="sudo -E"'], this'll create a .cargo/config.toml file in the current directory, which will be used to run the eBPF program with sudo privileges.
- we're gonna need rustup stable as well as nightly toolchains, so run this [rustup toolchain install stable] and [rustup toolchain install nightly --component rust-src].

# For testing purposes
- generate anomaly like behaviour via [cp /bin/ls /tmp/ls-test && /tmp/ls-test]
## deleted binary
cp /bin/ls /tmp/ls-test3 && /tmp/ls-test3 & rm /tmp/ls-test3
## suspicious binary name (if nc/ncat/socat is installed)
which nc && nc -h
## privilege anomaly - copy a binary somewhere non-standard and run as root
sudo cp /bin/ls /tmp/ls-root && sudo /tmp/ls-root

# For server Side
- install docker and docker-compose [ use sudo docker compose up -d ]
- then pip grpcio grpcio-tools "psycopg[binary]" psycopg-pool
then generate using [python -m grpc_tools.protoc \
    -Iproto \
    --python_out=. \
    --grpc_python_out=. \
    proto/alert.proto]
