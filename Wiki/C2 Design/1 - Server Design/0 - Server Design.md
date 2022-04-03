# Rizzo Server Design
Rizzo server infrastucture is divided into two key compenents:

- Command and Control (C2) Server - Serves instuctions, and records instuction outputs.
- Stations - Implement one or more "Channels" that facilitate communication with RATs.

The C2 Server is at the core of the framework. Operators interact with APIs on the C2 Server to orchestrate the other components of the framework. Stations are designed to introduce a layer of abstraction to the communication between Implants and the C2 Server. This design also helps protect the C2 Server from being discovered and blocked by our targets.

