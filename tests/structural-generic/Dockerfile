FROM python@sha256:60085124ee6bb2aa2597139f73c6c0715bba533b0ac3868420010ea099cae30a
WORKDIR /opt/structural
COPY analyzer.py capture.py capture_cases.py inputs.json build-profile-v2.sh ./
COPY subjects/*.c ./sources/
RUN test -x /usr/bin/gcc && test -x /usr/bin/objdump && \
    ulimit -f 32768 && ulimit -n 64 && timeout 60s /bin/sh build-profile-v2.sh
ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/python3", "-I", "-B", "/opt/structural/capture_cases.py"]
