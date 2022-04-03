## Bridges
Bridges are just Stations that are meant to be run inside the target network. Unlike a regular station, that communicates directly with our C2 Server, Bridges comminucate back to other Stations. Bridges can be used to facilitate communication with Implants on systems that do not have direct outbound Internet access.

For example, it is best practice to disable outbound Internet access on critical servers, like Domain Controllers. If this control has been applied to our target network, but we need to run an implant on a Domain Controller, then we can run a bridge on another compromised internal system, and create an Implant that calls back to our bridge to execute on the Domain Controller. 

Example Bridge Implant Execution Loop:
```ruby


```