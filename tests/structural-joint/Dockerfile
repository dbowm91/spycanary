FROM python@sha256:60085124ee6bb2aa2597139f73c6c0715bba533b0ac3868420010ea099cae30a
WORKDIR /opt/structural
COPY subject.c capture.py flow_capture.py joint_capture.py joint_compare.py ./
RUN printf '%s\n' \
    'e74ad57ed0a613bf1b50c9a7817bbb53efc59f7de00699e0fc13a49bb13e9413  subject.c' \
    'ff4eb0384409b10fdd9c4a09684c2aaf864079d0d3910800091b46230b187be1  flow_capture.py' \
    '62092f744c7d5314544df21fc4bf59ce5905274ca261752c48fc7d6dc4194a2c  capture.py' | sha256sum -c - && \
    test -x /usr/bin/gcc && test -x /usr/bin/readelf && test -x /usr/bin/objdump && \
    /usr/bin/gcc -O0 -fno-builtin -fno-pie -no-pie -fno-stack-protector -DENABLE_OUTPUT=0 -o baseline subject.c && \
    /usr/bin/gcc -O0 -fno-builtin -fno-pie -no-pie -fno-stack-protector -DENABLE_OUTPUT=1 -o candidate subject.c
ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/python3", "-I", "-B", "/opt/structural/joint_capture.py"]
