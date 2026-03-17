FROM python:3.12-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_NO_CACHE_DIR=1 \
    PATH="/root/go/bin:/usr/local/go/bin:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends \
    git curl wget ca-certificates golang-go build-essential \
    whatweb wafw00f \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements-core.txt requirements-ai.txt requirements.txt ./
RUN pip install --upgrade pip && pip install -r requirements-ai.txt

RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest && \
    go install github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install github.com/projectdiscovery/katana/cmd/katana@latest && \
    go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && \
    go install github.com/tomnomnom/waybackurls@latest && \
    go install github.com/tomnomnom/assetfinder@latest && \
    go install github.com/lc/gau/v2/cmd/gau@latest

RUN git clone --depth 1 https://github.com/maurosoria/dirsearch.git /opt/dirsearch && \
    printf '#!/usr/bin/env bash\npython3 /opt/dirsearch/dirsearch.py "$@"\n' > /usr/local/bin/dirsearch && \
    chmod +x /usr/local/bin/dirsearch

COPY . .

RUN chmod +x scanner.py web.py

EXPOSE 8080

CMD ["python3", "web.py"]
