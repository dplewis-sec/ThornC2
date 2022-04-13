 const manifest = {
  "title": "Ping",
  "task_type": "os_shell",
  "author": "ph3eds",
  "description": "Demo a very basic module with multiple params.",
  "parameters":[
    {
      "name": "count",
      "placeholder": "{{COUNT}}",
      "type": "",
      "description": "Number of times to ping",
      "default": "4"
    },
    {
      "name": "host",
      "placeholder": "{{HOST}}",
      "type": "",
      "description": "host to ping",
      "default": ""
    }
  ]
}
export {manifest}
