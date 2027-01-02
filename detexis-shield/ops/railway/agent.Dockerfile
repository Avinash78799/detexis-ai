FROM python:3.12-slim
WORKDIR /srv
RUN pip install --no-cache-dir --only-binary=:all: websockets==17.4
COPY backend/app/malware.py app/malware.py
COPY ops/railway/file_agent.py .
USER 10001:10001
CMD ["python", "-B", "-u", "file_agent.py"]
