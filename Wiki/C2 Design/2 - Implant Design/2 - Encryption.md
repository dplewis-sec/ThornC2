## Encryption
To protect sensititve data, and avoid detection by proxies and firewalls, we need to bring our own encryption. All data sent between a RAT and its Station should be encrypted. Your encryption class will be instantiated and used by your Channel class.

Example Ecryption Class:
```ruby
class Crypto
  require 'openssl'
  def initialize(str)
    @iv = '1337deadbeef'
    @key = 'secretsecretsecretsecretsecretse'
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

For testing, it is easy to just use Base64 instead of encryption, but make sure to use actual encryption on campaigns!

Base64 Example:
```ruby
class Crypto
 require 'base64'
 def enc(data)
   Base64.encode64(data)
 end

 def dec(data)
   Base64.decode64(data)
 end
end
```

