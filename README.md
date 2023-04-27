Read the Wiki ;)


sudo docker build -t caddy .
sudo docker run -v $PWD/Caddyfile:/etc/caddy/Caddyfile --network=host caddy:latest
