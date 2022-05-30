def envkey()
  require 'digest'
  require 'base64'
  user = ENV['USER']
  md5 = Digest::MD5.new
  md5.update user
  if md5.hexdigest == '{{USERNAME}}'
    return Base64.decode64("{{STATION}}")
  else
    exit
  end
end
