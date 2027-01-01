ARG UERANSIM_VERSION=v3.2.8

# ---- build -------------------------------------------------------------------
FROM ubuntu:22.04 AS build

ARG UERANSIM_VERSION
ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        wget \
        patch \
        cmake \
        g++ \
        make \
        libsctp-dev \
        lksctp-tools \
        libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

RUN wget -qO- \
    "https://github.com/aligungr/UERANSIM/archive/refs/tags/${UERANSIM_VERSION}.tar.gz" \
    | tar -xz --strip-components=1

# Apply the 5GC modification patch set, in numeric order, over stock UERANSIM.
# Each patch is a portable unified diff (git-style a/ b/ prefixes → patch -p1) so
# the modded UE can be reproduced on any deployment by dropping in patches/.
# See tools/ueransim/CLAUDE.md for the per-feature catalogue and dev workflow.
#   0001 — skip unknown optional NAS IEs (TS 24.007 §11.2.4) instead of crashing
#   0010 — URSP / UE policy delivery service (TS 24.501 Annex D, TS 24.526)
#   0020 — URSP rule evaluation + autonomous session + nr-cli verbs
#          (ursp-show / ursp-match / ursp-establish / ps-modify)
#   0030 — NW-initiated PDU session modification: UE 0xCB→0xCC handler + gNB
#          NGAP PDUSessionResourceModify forwarding (TS 23.502 §4.3.3.2)
#   0040 — gNB NGAP LocationReportingControl → LocationReport (TS 38.413 §8.17)
#   0041 — gNB NRPPa E-CID transport, real ASN.1 APER (TS 38.455 §8/§9)
#   0042 — LPP A-GNSS UE responder: payload container type 3 (TS 24.501
#          §9.11.3.40) → TS 37.355 UNALIGNED-PER codec mirroring shared/lpp;
#          ProvideCapabilities / anchor-seeded synthetic GNSS measurements /
#          gnss-Error; LPP_GNSS_NONE=1 negative mode (docs/procedures/LPPRelay.md)
#   0050 — UE re-registration on NW-initiated deregistration with
#          "re-registration required" (TS 24.501 §5.5.2.3.2)
#   0051 — gNB AMF selection fallback for initial NAS messages without a
#          Requested NSSAI (Service Request from CM-IDLE, secured Registration
#          Update) — stock selectAmf drops them with "AMF selection failed"
#   0052 — CN Paging fix: gNB RRC read aMFPointer (a 6-bit BIT STRING) with
#          GetBitStringInt<10>, which returns 0 when sourceBitLength(6) < 10, so
#          any AMF Pointer != 0 was relayed as 0 and the UE's 5G-S-TMSI compare
#          silently failed (never "Responding to received Paging"). Fixed to
#          <6> + a UE-side debug log on mismatch (TS 23.003 §2.10.1, TS 38.413 §9.2.8)
#   0060 — IPv4/IPv6/IPv4v6 PDU session type selection (nr-cli ps-establish
#          <type>, config sessions[].type); TUN IPv6 SLAAC via "ip -6 token"
#          once the UPF's Router Advertisement arrives (TS 23.501 §5.8.2.2.2)
#   0080 — opt-in 5GMM capability (IEI 0x10, TS 24.501 §9.11.3.1) / 5GSM
#          capability (IEI 0x28, §9.11.4.1) bits from ue.yaml
#          mmCapabilityBits / smCapabilityBits ("octet.bit" lists); absent =
#          byte-identical stock encoding
#   0100 — gNB reconnects to the AMF after SCTP association loss (bars the
#          cell, drops UE contexts locally, retries NG Setup, Time To Wait
#          honoured); UE treats a barred MIB as radio link failure and sends
#          a Mobility Registration Update (TS 38.413 §8.7.1, TS 24.501
#          §5.5.1.3.2 f))
#   0101 — gNB no longer terminates on AMF loss: the SCTP receiver thread
#          catches socket errors / end of stream, reports the loss and waits to
#          be cancelled; a send on a lost association is dropped (SIGPIPE
#          ignored) (TS 38.413 §8.7.1)
#   0120 — UE releases non-emergency PDU sessions locally on Registration
#          (mobility) / Service Reject #9 and #10, so they are re-established
#          after the new initial registration (TS 24.501 §5.5.1.3.5,
#          §5.6.1.5, §5.1.3.2.1.2.2)
#   0130 — URSP DNN traffic descriptor component 0x88: decode, display and
#          rule matching (TS 24.526 §5.2)
COPY tools/ueransim/patches/ /patches/
RUN set -e; for p in /patches/*.patch; do \
        echo "Applying $p"; \
        patch -p1 --no-backup-if-mismatch < "$p"; \
    done

RUN cmake -DCMAKE_BUILD_TYPE=Release -G "CodeBlocks - Unix Makefiles" . -B cmake-build && \
    cmake --build cmake-build --target all -- -j"$(nproc)" && \
    mkdir -p /out && \
    cp cmake-build/nr-gnb cmake-build/nr-ue cmake-build/nr-cli /out/ && \
    cp cmake-build/libdevbnd.so /out/ && \
    cp tools/nr-binder /out/

# ---- runtime -----------------------------------------------------------------
FROM ubuntu:22.04

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        libsctp1 \
        iproute2 \
        iptables \
        iputils-ping \
        iperf3 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /out/ /ueransim/

ENV PATH="/ueransim:${PATH}"

WORKDIR /ueransim
