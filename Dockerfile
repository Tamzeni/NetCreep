FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends libpcap0.8t64 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV NETCREEP_DATA_DIR=/data PYTHONUNBUFFERED=1
RUN useradd --no-create-home netcreep && install -d -m 700 -o netcreep -g netcreep /data
VOLUME /data
USER netcreep
EXPOSE 8000
CMD ["sh", "-c", "python manage.py migrate --noinput && exec waitress-serve --listen=0.0.0.0:8000 netcreep.wsgi:application"]
