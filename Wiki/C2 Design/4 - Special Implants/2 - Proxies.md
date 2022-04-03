## Proxies

With File Explorers, we showed how we can leverage task_io to send and recieve data piped to and from open file handles. Proxies are very similar, but instead of using file handles as the end of our data pipe, we will use network sockets. While File Explorers only required us to move data in a single direction, Proxies will require that we account for duplex communication. There are several common Proxy types we might want to utiliize on an operation:

- TCP Proxy - Similar to using `ssh -L`. Target a specifc device on a specfic port.
- SOCK Proxy - Similar to using `ssh -D`. Set up a generic proxy for multiple targets and ports.
- HTTP Proxy - Route traffic just for web services.



