FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    git wget unzip \
    virtualenvwrapper python3-dev python3-pip python-is-python3 python3-venv \
    openjdk-21-jdk \
    clang-15 lld-15 llvm-15-dev libzstd-dev libxml2-dev libncurses-dev \
    qemu-user \
    libc6-armhf-cross libc6-arm64-cross \
    libc6-mips-cross libc6-mips64-cross \
    libc6-powerpc-cross libc6-powerpc-ppc64-cross \
    libc6-mipsel-cross libc6-mips64el-cross \
    libc6-ppc64el-cross libc6-s390x-cross \
    && rm -rf /var/lib/apt/lists/*

# Architecture-specific build dependencies, so the image builds on an arm64
# host (Apple silicon) as well as x86_64:
#   gcc-multilib has no arm64 candidate, and is only needed to build 32-bit
#     objects on x86_64.
#   keystone-engine publishes no arm64 wheel, so pip builds it from the sdist
#     and needs cmake.
RUN apt-get update && \
    if [ "$(uname -m)" = "x86_64" ]; then \
        apt-get install -y gcc-multilib; \
    else \
        apt-get install -y cmake; \
    fi && \
    rm -rf /var/lib/apt/lists/*

RUN wget -qO- https://apt.llvm.org/llvm-snapshot.gpg.key | tee /etc/apt/trusted.gpg.d/apt.llvm.org.asc \
    && echo "deb http://apt.llvm.org/noble/ llvm-toolchain-noble-19 main" | tee /etc/apt/sources.list.d/llvm.list \
    && apt-get update && apt-get install -y clang-19 lld-19 \
    && rm -rf /var/lib/apt/lists/*

RUN wget https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.2_build/ghidra_12.1.2_PUBLIC_20260605.zip \
    && unzip /ghidra_12.1.2_PUBLIC_20260605.zip

ENV GHIDRA_INSTALL_DIR=/ghidra_12.1.2_PUBLIC

ENV UV_PYTHON_INSTALL_DIR=/opt/python
RUN --mount=from=ghcr.io/astral-sh/uv:0.13.13,source=/uv,target=/usr/local/bin/uv \
    uv venv --python 3.13 --seed /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"

COPY . /patcherex2

RUN pip install -U pip
RUN NYXSTONE_LLVM_PREFIX=/usr/lib/llvm-15 pip install --group /patcherex2/pyproject.toml:dev --group /patcherex2/pyproject.toml:test -e /patcherex2[all]

CMD ["/bin/bash"]
