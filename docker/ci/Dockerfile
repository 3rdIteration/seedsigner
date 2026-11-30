# Linux image that mirrors the GitHub Actions test jobs (.github/workflows/tests.yml),
# so a CI failure can be reproduced locally on the same OS release and Python version.
#
#   BASE_IMAGE      the OS the runner uses, e.g. ubuntu:24.04, ubuntu:26.04 (what
#                   ubuntu-latest moved to in November 2026), or debian:trixie (the
#                   GnuPG 2.4.7 / libgcrypt 1.11.0 pairing SeedSigner OS ships)
#   PYTHON_VERSION  any version uv can install, e.g. 3.10, 3.12, 3.13, 3.14
#
# Built and run by docker/ci/run.sh; see docker/ci/README.md.
ARG BASE_IMAGE=ubuntu:26.04
FROM ghcr.io/astral-sh/uv:0.5.11 AS uv

FROM ${BASE_IMAGE}
ARG PYTHON_VERSION=3.12

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONUNBUFFERED=1 \
    UV_PYTHON_INSTALL_DIR=/opt/python

# The same OS packages as the workflow's "Install dependencies" step, plus what the
# runner image has preinstalled and the source builds need (pyscard compiles against
# pcsclite with swig).
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      gnupg2 pinentry-curses pinentry-tty libzbar0 libpcsclite-dev pcscd swig \
      build-essential ca-certificates git \
      libgl1 libglib2.0-0 libraqm0 \
 && rm -rf /var/lib/apt/lists/*

# CI uses actions/setup-python; uv installs the same CPython release independent of
# what the OS packages.
COPY --from=uv /uv /usr/local/bin/uv
RUN uv python install "${PYTHON_VERSION}" \
 && uv venv --seed --python "${PYTHON_VERSION}" /opt/venv
ENV PATH=/opt/venv/bin:$PATH \
    VIRTUAL_ENV=/opt/venv

# Dependencies are baked in so a run only copies the source and installs it. The
# requirement files come from a small context run.sh assembles.
COPY requirements/ /tmp/requirements/
RUN cd /tmp/requirements \
 && python -m pip install --upgrade pip \
 && pip install -r requirements.txt -r requirements-desktop.txt -r tests/requirements.txt \
 && pip install -r l10n/requirements-l10n.txt \
 && rm -rf /tmp/requirements /root/.cache/pip

WORKDIR /work
