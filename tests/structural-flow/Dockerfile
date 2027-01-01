FROM python@sha256:60085124ee6bb2aa2597139f73c6c0715bba533b0ac3868420010ea099cae30a
WORKDIR /opt/structural
COPY subject.c capture.py flow_capture.py ./
RUN test -x /usr/bin/gcc && test -x /usr/bin/readelf && test -x /usr/bin/objdump && \
    /usr/bin/gcc -O0 -fno-builtin -fno-pie -no-pie -fno-stack-protector -DENABLE_OUTPUT=0 -o baseline subject.c && \
    /usr/bin/gcc -O0 -fno-builtin -fno-pie -no-pie -fno-stack-protector -DENABLE_OUTPUT=1 -o candidate subject.c
ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/python3", "-I", "-B", "/opt/structural/flow_capture.py"]
