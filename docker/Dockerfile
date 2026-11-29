# Ubuntu kernel .deb build environment for the arp_project tree, with the
# toolchain debian.master/config/annotations asks for: gcc 15.3, rustc 1.97,
# pahole 1.31, bindgen 0.72, and what debian/scripts/dkms-build needs for
# zfs and v4l2loopback (curl, dkms, autotools). ccache reuses the host cache.
FROM ubuntu:26.10

ARG DEBIAN_FRONTEND=noninteractive
RUN sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/ubuntu.sources \
    && apt-get update && apt-get -y dist-upgrade \
    && apt-get install -y --no-install-recommends \
        build-essential fakeroot devscripts dpkg-dev debhelper \
        bc bison flex cpio kmod rsync file git gawk ccache wget curl \
        libssl-dev libelf-dev libncurses-dev libudev-dev libpci-dev \
        libiberty-dev libdw-dev libnewt-dev libunwind-dev libcap-dev \
        libtraceevent-dev libbabeltrace-dev libzstd-dev liblzma-dev \
        zstd xz-utils lz4 pahole dwarves \
        python3 python3-dev python3-setuptools \
        rustc-1.97 rust-1.97-src rustfmt-1.97 bindgen \
        clang llvm libclang-dev \
        dkms autoconf automake libtool pkgconf uuid-dev openssl \
        libaudit-dev libnuma-dev libnl-3-dev libnl-genl-3-dev libbpf-dev \
        libdebuginfod-dev libtracefs-dev makedumpfile \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
