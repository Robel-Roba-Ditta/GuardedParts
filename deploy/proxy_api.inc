# mutual TLS to the application
proxy_pass https://api_nodes;
# fail over quickly to the other instance
proxy_connect_timeout 2s;
proxy_next_upstream error timeout;
proxy_next_upstream_tries 3;
error_page 502 504 = @again;
proxy_ssl_certificate         /certs/proxy.crt;
proxy_ssl_certificate_key     /certs/proxy.key;
proxy_ssl_trusted_certificate /certs/ca.crt;
proxy_ssl_verify on;
proxy_ssl_name api;
proxy_ssl_protocols TLSv1.3;
proxy_set_header Host $host;
proxy_set_header X-Forwarded-For $remote_addr;
proxy_set_header X-Forwarded-Proto https;
proxy_hide_header Strict-Transport-Security;
proxy_hide_header Content-Security-Policy;
proxy_hide_header X-Content-Type-Options;
proxy_hide_header X-Frame-Options;
proxy_hide_header Referrer-Policy;
proxy_hide_header Cross-Origin-Opener-Policy;
proxy_hide_header Cross-Origin-Resource-Policy;
