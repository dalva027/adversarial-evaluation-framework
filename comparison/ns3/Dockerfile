# ns-3 comparison demo
# Builds a minimal ns-3 (only the modules the DHCP example needs) plus the
# address-reuse case study in scratch/ip-reuse.cc.
#
#   docker build -t eipsim-compare-ns3 .
FROM ubuntu:24.04

ARG NS3_VERSION=3.49
# SHA-256 of the tarball as downloaded from nsnam.org on 2026-10-10. nsnam.org
# does not publish a checksum, so this only pins "the same file I built from".
ARG NS3_SHA256=81c9eb0839d2b527e9cc01db7eb0a521d8fc6a520ebb23d17f3a5c96e47b4d68
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        g++ cmake ninja-build python3 ca-certificates curl bzip2 patch time \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /opt
RUN curl -fsSL -o ns3.tar.bz2 "https://www.nsnam.org/releases/ns-${NS3_VERSION}.tar.bz2" \
 && echo "${NS3_SHA256}  ns3.tar.bz2" | sha256sum -c - \
 && tar xjf ns3.tar.bz2 \
 && rm ns3.tar.bz2 \
 && mv "ns-${NS3_VERSION}" ns-3

WORKDIR /opt/ns-3

# Stock build. "release" is -O3 without debug info; logs are switched back on
# because dhcp-example prints nothing without NS_LOG, asserts because they are
# the only thing between an API mistake and a silent segfault.
# Dependencies of the listed modules (core, network, stats, bridge,
# traffic-control, internet) are pulled in automatically.
RUN ./ns3 configure -G Ninja --build-profile=release \
        --enable-logs --enable-asserts --enable-examples \
        --enable-modules="internet-apps;csma;point-to-point;applications" \
 && ./ns3 build

# Case study. The patches are only copied in; run-demos.sh applies them inside
# the container it runs in, so the library in this image stays unpatched.
# sed strips CRs in case the files went through a CRLF checkout on Windows.
COPY ip-reuse.cc scratch/ip-reuse.cc
COPY run-demos.sh 01-dhcp-server-expiry-fix.patch 02-dhcp-server-random-selection.patch /opt/demo/
RUN sed -i 's/\r$//' scratch/ip-reuse.cc /opt/demo/* \
 && chmod +x /opt/demo/run-demos.sh \
 && ./ns3 build ip-reuse

CMD ["/opt/demo/run-demos.sh", "/out"]
