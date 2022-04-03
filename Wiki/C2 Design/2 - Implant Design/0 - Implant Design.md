# Implant Design

Every Rizzo implant is designed to have 4 key components:

- Environment Key - Make sure the RAT only runs on intended targets.
- Encryption - Keep your data safe in transit.
- Channel - Two fuctions for C2 Input/Output. Get instructions, return data, repeat.
- Execution - The strategy used to execute arbitrary instructions.

When you combine all these elements in an infinite loop, you get a Remote Access Trojan (RAT) that is both flexible and secure. By taking a modular design, we simplify the process of re-designing any of the four core components. This also allows us to mix and match different implementations of each component.

Note: Each RAT is a running instance of a malware implant which has the primary function of delivering arbitrary commands to the target system. These types of implants are also commonly known as "agents". You can have multiple active RATs that are running the same implant code. Agents serve a unique function that is distinct from other types of implants, like Proxies, and Bridges.

At a very high level, our agent's pseudocode will look like this:
```code
if(we are running on a non-target system){
  exit
}else{
  infinite loop {
    get encrypted instructions from Station
    decrypt instructions
    execute instructions
    encrypt instruction output
    send enccrypted output to Station
  }
}
```

Technically, you could achieve a minimal RAT with just an execution strategy and a Channel. However, your malicious code would likely be caught by AV/EDR if it is executed in a sandbox, and you might even get caught at the network level if you are trying to ingress binaries to the target or egress sensitive data like usenames and credentials. Therefore, it is best to include an environment keying function and bring your own encryption.
