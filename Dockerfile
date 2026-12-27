FROM public.ecr.aws/docker/library/python:3.13-alpine3.23
RUN apk add --no-cache --repositories-file /dev/null \
      --repository https://dl-cdn.alpinelinux.org/alpine/v3.23/main \
      iproute2-minimal nftables openssh-server libcap-utils openssl \
    && python3 -m pip install --no-cache-dir PyYAML==6.0.5 mcp==1.30.0 uvicorn==0.58.0 \
    && rm -f /etc/ssh/ssh_host_* \
    && adduser -D -H -u 20000 -s /bin/false jump \
    && printf 'jump:*\n' | chpasswd -e \
    && addgroup -g 20001 inventory \
    && adduser -D -H -u 20001 -G inventory -s /bin/false inventory

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY runtime.py managed_gateway.py admin_ssh.py admin_state.py admin_ui.py mcp_service.py mcp_proxy_worker.py service_network.py /app/
COPY assets/favicon.png /app/assets/favicon.png
