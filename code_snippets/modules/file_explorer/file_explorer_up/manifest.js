 const manifest = {
  "title": "File Explorer UP",
  "task_type": "file_explorer",
  "author": "ph3eds",
  "description": "Upload a file to a file explorer implant",
  "parameters":[
   {
      "name": "local_file_path",
      "placeholder": "{{LOCAL_PATH}}",
      "type": "",
      "description": "File path of file on C2 Server to upload",
      "default": ""
    },
    {
      "name": "remote_file_path",
      "placeholder": "{{REMOTE_PATH}}",
      "type": "",
      "description": "Folder path on the remote host to upload the file to",
      "default": ""
    }
  ]
}
export {manifest}
