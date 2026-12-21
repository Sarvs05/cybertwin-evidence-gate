FROM python:3.12-alpine
WORKDIR /lab
COPY service.py /lab/service.py
USER 65532:65532
ENTRYPOINT ["python", "/lab/service.py"]
