FROM python:3.12-slim
WORKDIR /app
COPY vulnapp.py pentest.py ./
COPY templates ./templates
COPY static ./static
COPY img ./img
EXPOSE 8000
CMD ["python3", "vulnapp.py"]
