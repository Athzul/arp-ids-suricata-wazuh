FROM wazuh/wazuh-agent:4.14.9

RUN python3 -m ensurepip --upgrade \
    && python3 -m pip install --no-cache-dir docker

COPY scripts/arp-isolate.py /var/ossec/active-response/bin/arp-isolate.py
RUN chown root:wazuh /var/ossec/active-response/bin/arp-isolate.py \
    && chmod 750 /var/ossec/active-response/bin/arp-isolate.py \
    && ln -sf /var/ossec/active-response/bin/arp-isolate.py /usr/local/bin/arp-isolate.py
