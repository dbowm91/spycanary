FROM python@sha256:60085124ee6bb2aa2597139f73c6c0715bba533b0ac3868420010ea099cae30a
COPY strace.deb libunwind.deb /tmp/
RUN dpkg -i /tmp/libunwind.deb /tmp/strace.deb && rm /tmp/libunwind.deb /tmp/strace.deb
WORKDIR /opt/structural
COPY Dockerfile trace_writes.py verify.py capture.py build.py corpus.json ./
COPY subjects/ ./subjects/
RUN test -x /usr/bin/gcc && test -x /usr/bin/strace && \
    ulimit -f 32768 && ulimit -n 64 && timeout 60s python3 -B build.py && \
    printf P > public.marker && printf R > private-readonly.marker && chmod 0444 public.marker private-readonly.marker
ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/python3", "-I", "-B", "/opt/structural/capture.py"]
