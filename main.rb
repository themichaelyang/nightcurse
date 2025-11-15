require_relative "./config"
require_relative "./app"

Config.validate!
App.run!