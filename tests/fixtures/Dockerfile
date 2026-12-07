FROM python:latest
ENV API_KEY=abc123
ADD https://example.com/app.tar.gz /app
RUN curl -s https://example.com/install.sh | sh
RUN chmod 777 /app
EXPOSE 22
USER root
CMD ["python", "app.py"]
