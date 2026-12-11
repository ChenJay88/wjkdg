FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir "flask>=3,<4" "gunicorn>=22,<24" "paramiko>=3,<6"
COPY app.py /app/app.py
COPY static /app/static
ENV DATA_DIR=/data
EXPOSE 8000
CMD ["gunicorn", "-b", "0.0.0.0:8000", "-w", "2", "--threads", "4", "--timeout", "300", "app:app"]
