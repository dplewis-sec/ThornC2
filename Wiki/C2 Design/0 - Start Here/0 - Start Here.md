# Introducing Rizzo
Rizzo is a framework for writing malware implants. Implants, at their core, are just bundles of code that are designed to execute on target systems, and provide remote access to target networks. This document is designed as a tutorial on how to write robust malware implants by applying a conceptual framework to malware design. To describe the Rizzo framework, we will apply a consistent set of vocabulary to the framework's key components. In some cases, this vocabulary is consistent with many other Command and Control (C2) frameworks. In other cases, language was chosen specifically to convey the purpose of components that do not appear in other frameworks, or to disambiguate commonly missapplied terms.

## Ruby Examples? I thought hackers use Python?
They do.

Overall, Ruby is not likely to be very useful as a malware implant. Therefore, the writer (ph3eds) greatly encourages the reader (you) to follow along and implement these concepts in the language of their choice.

Ruby was chosen because its syntax is very simple and was designed to mimic written English. That makes it very easy to read! Ruby also has a nice REPL shell (irb) to play with the code examples. Ruby's package manager (gem) is also very simple and dependable (sorry Python).

I am actually not a big Ruby fan. All of the example code is just pieced together from top Google results. For context, the core README, including Ruby examples, was written in a single workday. This proves a big point! If, armed with a solid conceptual framework, I can quickly write good working examples in Ruby, then you can do the same in your prefered language.

Challenge: Implement your own custom Implant as you read along! It's fun!

## Is Rizzo Written in Ruby?
No.

But the example code does provide a bare-bones test server written in Ruby just for fun. The real C2 Server is written in NodeJS and has way more features.

## Why is it called Rizzo?
C2 Implants are commonly refered to as "Remote Access Trojans", or RATs. 

Rizzo the Rat is a character from The Muppet Show, who according to his fan page is "...a rat who has a tendency to crack mocking jokes at others or make fun of them. Sometimes, as seen in The Muppets Take Manhattan, he tries to cheat people into getting something he wants. However, he also has a sensitive side..."

He's a crafty rat. And it's a fun excuse to use other rat puns.