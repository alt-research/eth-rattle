# eth-rattle for hive. The program is built outside, and lies beside this file.
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends python3 && rm -rf /var/lib/apt/lists/*
COPY client /usr/local/bin/client
COPY genesis.json start.py /
COPY enode.sh /hive-bin/enode.sh
RUN chmod +x /hive-bin/enode.sh && echo local > /version.txt
# 0 or 1: the version of Bogota, for tests whose first state doesn't show it.
ARG hegota_devnet
ENV HIVE_HEGOTA_DEVNET=$hegota_devnet
EXPOSE 8545 8551 30303 30303/udp
ENTRYPOINT ["python3", "-u", "/start.py"]
