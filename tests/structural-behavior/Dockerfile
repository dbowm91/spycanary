FROM python@sha256:60085124ee6bb2aa2597139f73c6c0715bba533b0ac3868420010ea099cae30a
COPY strace.deb libunwind.deb /tmp/
RUN dpkg -i /tmp/libunwind.deb /tmp/strace.deb && rm /tmp/libunwind.deb /tmp/strace.deb
WORKDIR /opt/structural
COPY subject.c build.sh analyzer_cfg.py analyzer.py capture.py trace_fixture.py joint_capture.py joint_compare.py behavior_fixture.py behavior_compare.py ./
RUN printf '%s\n' \
    '577833ba07ea8fcb4047dbcb036280f9069978034243fc2c2ecd4eb6f1c0718d  subject.c' \
    '5fa87f171648c1d1c862b4a5469123ed11c247aa16fd351d100abb1d6d019238  analyzer_cfg.py' \
    '0154e2067b8e3a24b263b8725684216b389804141130b3ad4b5d86ff5b496445  analyzer.py' \
    '62092f744c7d5314544df21fc4bf59ce5905274ca261752c48fc7d6dc4194a2c  capture.py' | sha256sum -c - && \
    test -x /usr/bin/gcc && test -x /usr/bin/objdump && test -x /usr/bin/strace && \
    ulimit -f 32768 && ulimit -n 64 && timeout 60s /bin/sh build.sh && \
    printf P > public.marker && printf Q > private.marker && chmod 0444 public.marker private.marker artifacts.sha256
ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/python3", "-I", "-B", "/opt/structural/joint_capture.py"]
