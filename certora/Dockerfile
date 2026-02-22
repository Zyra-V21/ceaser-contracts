FROM python:3.11-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        openjdk-21-jre-headless \
        curl \
        git \
        nodejs \
        npm \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir certora-cli solc-select

# Install both solc versions used by the project
# PoseidonT3/T4 use >=0.7.0, everything else uses ^0.8.20
RUN solc-select install 0.8.20 && \
    solc-select install 0.8.27 && \
    solc-select use 0.8.27

WORKDIR /project

COPY run.sh /usr/local/bin/certora-run
RUN chmod +x /usr/local/bin/certora-run

ENTRYPOINT ["certora-run"]
