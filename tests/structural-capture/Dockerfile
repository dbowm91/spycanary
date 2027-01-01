FROM python@sha256:60085124ee6bb2aa2597139f73c6c0715bba533b0ac3868420010ea099cae30a
WORKDIR /opt/structural
COPY baseline.c candidate.c capture.py ./
RUN test -x /usr/bin/gcc && test -x /usr/bin/readelf && \
    /usr/bin/gcc -O0 -fno-builtin -o baseline baseline.c && \
    /usr/bin/gcc -O0 -fno-builtin -o candidate candidate.c
ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/python3", "-I", "-B", "/opt/structural/capture.py"]
