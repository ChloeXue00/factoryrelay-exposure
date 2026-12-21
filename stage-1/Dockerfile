FROM python:3.12-slim
WORKDIR /app
COPY server.py .
RUN mkdir -p /data
ENV PORT=8080
CMD ["python", "server.py"]
