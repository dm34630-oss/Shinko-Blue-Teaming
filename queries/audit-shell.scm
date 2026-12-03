; Flag sudo invocations in shell scripts
(command
  name: (command_name (word) @sudo_cmd)
  (#eq? @sudo_cmd "sudo")) @sudo_call

; Flag eval usage
(command
  name: (command_name (word) @eval_cmd)
  (#eq? @eval_cmd "eval")) @eval_call

; Flag chmod 777 permissions
(command
  name: (command_name (word) @chmod_cmd)
  argument: (word) @mode
  (#eq? @chmod_cmd "chmod")
  (#eq? @mode "777")) @world_writable_chmod
