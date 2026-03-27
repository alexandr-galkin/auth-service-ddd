FROM ubuntu:latest
LABEL authors="Galkin"

ENTRYPOINT ["top", "-b"]