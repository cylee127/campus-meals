FROM ubuntu:24.04
RUN printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d \
    && chmod 755 /usr/sbin/policy-rc.d \
    && apt-get -o APT::Update::Error-Mode=any update -qq \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends keepalived python3 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /check
COPY check-ingress.py /usr/local/lib/campus-meals/check-ingress
RUN chmod 755 /usr/local/lib/campus-meals/check-ingress
COPY keepalived.conf.in render.py w3.py test_configuration.py ./deploy/p7/vip/
CMD ["python3", "-m", "deploy.p7.vip.test_configuration"]
