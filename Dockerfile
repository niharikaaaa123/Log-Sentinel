FROM python:3.12-slim
WORKDIR /app
COPY sentinel ./sentinel
COPY samples ./samples
USER nobody
CMD ["python", "-m", "sentinel.web"]
