 const manifest = {
  "title": "Shell Command",
  "task_type": "os_shell",
  "author": "ph3eds",
  "description": "This module is to schedule generic shell command 'one-liners' on linux systems.",
  "parameters":[
    {
      "name": "command",
      "placeholder": "{{COMMAND}}",
      "type": "text",
      "decription": "OS Command to run",
      "default": ""
    }
  ]
}
export {manifest}