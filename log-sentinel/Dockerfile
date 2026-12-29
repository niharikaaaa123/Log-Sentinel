FROM python:3.12-slim
WORKDIR /app
COPY sentinel ./sentinel
COPY samples ./samples
USER nobody
ENTRYPOINT ["python", "-m", "sentinel"]
CMD ["--ssh", "samples/auth.log", "--web", "samples/access.log"]
