FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 TZ=Europe/Rome
WORKDIR /app

# Guarantee the OS timezone database even if the slim base image omits it.
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tzdata \
    && ln -snf "/usr/share/zoneinfo/$TZ" /etc/localtime \
    && echo "$TZ" > /etc/timezone \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && mkdir -p /data \
    && chown 10001:10001 /data

COPY app.py misp_feed.py ./

USER 10001:10001
# Verify the timezone used by Python logging in winter and summer.
RUN test -r /usr/share/zoneinfo/Europe/Rome \
    && python -c "import logging, time; from datetime import datetime, timezone; assert [time.strftime('%z', logging.Formatter.converter(datetime(2026, month, 15, tzinfo=timezone.utc).timestamp())) for month in (1, 7)] == ['+0100', '+0200']"
EXPOSE 8080
CMD ["python", "app.py"]
