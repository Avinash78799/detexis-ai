FROM python:3.12-slim
WORKDIR /srv
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y && rm -rf /var/lib/apt/lists/*
RUN python -m pip install --no-cache-dir --upgrade pip==26.2.2
COPY backend/requirements.txt .
COPY sensor-sdk /sensor-sdk
RUN pip install --no-cache-dir -r requirements.txt /sensor-sdk
ARG WITH_ML=0
COPY ml/requirements.txt ./ml-requirements.txt
RUN if [ "$WITH_ML" = "1" ]; then pip install --no-cache-dir -r ml-requirements.txt; fi
COPY backend/app ./app
COPY backend/create_site.py ./
COPY backend/alembic.ini ./
COPY backend/migrations ./migrations
RUN useradd --uid 10001 --create-home shield
USER 10001
CMD ["sh", "-c", "python -m app.wait_for_database && alembic upgrade head && exec uvicorn app.main:app --host 0.0.0.0 --port 8000"]
