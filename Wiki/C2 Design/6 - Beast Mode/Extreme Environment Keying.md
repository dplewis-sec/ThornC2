# Next Level Environment Keying
In previous sections, we applied environment keying strategies to protect our callback location from Incident Response. However, the remainder of our Implant code was still exposed for analysis. So, while it might be difficult to determine the location of our Station, IR could still easily understand the overall program flow of our Implant, and potentially signature based on key features or behaviors.

To take things a step further, we 

Mix enviroment keying + Eval() to encrypt the rest