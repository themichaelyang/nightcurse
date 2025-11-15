require 'bundler/setup'
require 'sinatra/base'
require 'dotenv'
require 'recurse_center'

module Settings
  def self.validate!
    required_env = Dotenv.parse(".env.template").keys
    missing_env = required_env.reject { ENV.has_key?(_1) }
    raise "Missing keys: #{missing_env}" unless missing_env.empty?
  end
end

Dotenv.load
Settings.validate!

recurse_center = RecurseCenter::Client.new(
  api_key: ENV["RECURSE_CENTER_API_KEY"] # This is the default and can be omitted
)

class App < Sinatra::Application
  get '/' do
    'hello world'
  end
end

App.run!