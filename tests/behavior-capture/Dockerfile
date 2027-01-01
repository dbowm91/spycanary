FROM python@sha256:493c6c74ffc9a9c235ac232846b1fef2820e08dcdf3ac3218b31a9ca074ff66d
COPY strace.deb libunwind.deb /tmp/
RUN dpkg -i /tmp/libunwind.deb /tmp/strace.deb && rm /tmp/libunwind.deb /tmp/strace.deb
WORKDIR /opt/capture
COPY behavior_fixture.py behavior_compare.py subject.py capture.py release_baseline.py release_candidate.py ./
ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/python3", "-I", "-B", "/opt/capture/capture.py"]
