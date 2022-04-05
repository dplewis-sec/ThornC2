# Key Design Elements

## Task Types
To keep things simple, and reduce the amount of code that might become signatured by an AV/EDR solution, RATs should be designed to execute a single type of task. 

Why?

Many other C2 frameworks take a "kitchen sink" approach to the execution problem. They include code to run commands, run scripts, run shellcode, etc., just in case the operator needs those capabilites. However, this approach exposes all of your custom code every time you deploy a RAT. Instead, we can take the specialized execution strategy approach, and use an existing RAT to stage another RAT with different execution capabilities if and when we need to run a module of a different task type.

## Module Parameters

Another key design choice is that tasks do not require any additional argument processing, and should always return a value. Many other C2 frameworks do this a different way. For example, to execute a .NET assembly in memory, most agents are designed to download and import the assembly into memory, and then run the assembly with additional arguments, either downloaded separately from the C2 server, or bundled along with the assembly. This design increases the required complexity of the RAT's code, and therefore increases the amount of telemetry that AV/EDR products can potentially signature. 

Instead, if we design modules so that parameters can by pre-populated by the C2 Server, and contain a single entrypoint to be called by our RAT, then we greatly simplify our RAT design. To achieve this design for our .NET assembly example, we can write our module code with unique placeholders for parameters, have our C2 Server find and replace these values with ones supplied by the operator when scheduling the task for the RAT, and compile the instructions using a cross-compiler like Mono. Then, all the RAT has to do is download the .NET assebly, run it by calling main(), and return the output.

## Module Output

Why should we write modules that always return some output?

Because, then we know they completed execution! Even for modules that are only designed to make a config change, or run a lateral movement command, we can always come up with something useful to return to the operator to give them a sense of whether the execution was successful.

## "Hard Coded" Parameters in Implant Code
You may notice that all of the core components (keying, crypto, channel, exec) only take a single parameter, or no parameters at all, and use "hard coded" strings for all other required values. This might seem like a bad idea under conventional program design. However, this is a very intentional design element. The reason why we "hard code" required values, like cypto keys, directly in the function bodies is because it makes all of the function signatures consistent, and as simple as possible. This allows us to directly swap one implementation with another, without refactoring any code.

In addition, we will be using our component implementations as templates. By templatizing (is that a word?) our components, we can write code to fill out the neccessary elements programatically. Consider the earlier AES crypto example as a template for AES encryption:

```ruby
class Crypto
  require 'openssl'
  def initialize(str)
    @iv = '{{IV}}'
    @key = '{{KEY}}'
  end

  def enc(data)
    cipher = OpenSSL::Cipher.new('aes-256-gcm')
    cipher.encrypt
    cipher.iv = @iv
    cipher.key = @key
    encrypted = cipher.update(data) + cipher.final
  end
 
  def dec(data)
    decipher = OpenSSL::Cipher.new('aes-256-gcm')
    decipher.decrypt
    decipher.iv = @iv
    decipher.key = @key
    plain = decipher.update(data)
  end
end
```

We can now write a little JSON blob to describe this Crypto implementation to other operators, and include a set of parameters that could be programmatically parsed and replaced with operator-supplied values:

```json
{
  "title": "AES",
  "lang": "ruby",
  "implements": "crypto",
  "author": "ph3eds",
  "description": "This is an AES crypto strategy that utilizes aes-256-gcm from Ruby's 'openssl' library. Operator should supply an AES Initialization Vector, and shared private key. Because this is symetric crypto, you can copy/paste the same code for your Station.",
  "params":[
    {
      "name": "iv",
      "placeholder": "{{IV}}",
      "type": "text",
      "decription": "12 character Initialization Vector",
      "default": "1337deadbeef"
    },
    {
      "name": "key"
	  "placeholder": "{{KEY}}",
      "type": "text",
      "decription": "32 character Shared Key",
      "default": "secretsecretsecretsecretsecretse"
    }
  ]
}
```

This way, we can dynamically generate a form for the operator to fill out, and provide the operator with ample detail on how to use this template.

Replacing values with Node.js:
```node
import fs from 'fs'
let template = fs.readFileSync('crypto_AES.rb','utf8')
let manifest = JSON.parse(fs.readFileSync('crypto_AES.json','utf8'))
let supplied_values = {"{{KEY}}": "secretsecretsecretsecretsecret12"}
for(const param of manifest.params){
  let placeholder = param.placeholder
  let value = supplied_values[placeholder]
  if (value != undefined){
    template = template.replace(placeholder, value)
  }else{
    template = template.replace(placeholder, param.default)
  }
}
console.log(template)
```

This allows operators to quickly generate functioning RAT and Station components to build custom RATs that suit their needs. It also makes it easy to share component implementations with other operators and build out a large arsenal of RAT features. The same strategy can be applied to task modules.