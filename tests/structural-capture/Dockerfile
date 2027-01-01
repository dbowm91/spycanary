FROM python@sha256:493c6c74ffc9a9c235ac232846b1fef2820e08dcdf3ac3218b31a9ca074ff66d
WORKDIR /opt/structural
COPY baseline.c candidate.c capture.py ./
RUN test -x /usr/bin/gcc && test -x /usr/bin/readelf && \
    /usr/bin/gcc -O0 -fno-builtin -o baseline baseline.c && \
    /usr/bin/gcc -O0 -fno-builtin -o candidate candidate.c
ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/python3", "-I", "-B", "/opt/structural/capture.py"]
