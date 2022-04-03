# Special Implants
In addition to the Download -> Execute -> Upload -> Repeat pattern that we need for Command and Control, there are other useful implants that we may fequently want or even need to accomplish certain tasks. These "special" implants include:

- File Explorers - View files, infiltrate files to the target, and exfiltrate files from the target.
- Proxies - Create HTTP/SOCKS4/SOCKS5 to proxy traffic to sytems on the target network.
- Bridges - Stations that run on target systems to bridge network segments.

Each of these implants are typically going to require the implant code to run for a longer duration than we would want from a basic C2 command. C2 commands are better suited for quick "call and response" type actions. As mentioned before, including all of these capabilities into a single RAT only serves to complicate the RAT code and over expose our custom codebase. Therefore, it is better to delploy these techniques as seperate, specialized implants. If we have an active RAT calling back consistently on a Channel, then we can be reasonable assured that we can transfer arbitrary data, like files or SOCKS packets, over that same or similar Channel.

The only major diffrence between these Implants and C2 Implants is the implementation of the core execution loop. We still need to include Environment Keying to safeguard our payloads, and Channel code that includes the ability to secure our data with Encryption. We will utilize the fact that our task_io function supports both sending data to, and recieving data from our C2 Server, to start redirecting data to/from files, and to/from network resources.