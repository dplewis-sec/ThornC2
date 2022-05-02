 const manifest = {
  "title": "HTTP Demo Station Channel",
  "component_type": "station_channel",
  "author": "ph3eds",
  "description": "Most basic HTTP station for demo purposes",
  "mitre": ["T1071.001"],
  "references": ["https://attack.mitre.org/techniques/T1071/001/"],
  "parameters":[
    {
      "name": "c2_server",
      "placeholder": "{{C2_SERVER}}",
      "type": "",
      "description": "C2 server to use for get_task and task_io.",
      "default": ""
    }
  ]
}
export {manifest}
