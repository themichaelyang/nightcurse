require "bundler/setup"
require "dotenv"
Dotenv.load

module Config
  def self.validate!
    required_env = Dotenv.parse(".env.template").keys
    missing_env = required_env.reject { ENV.has_key?(_1) }
    raise "Missing keys: #{missing_env}" unless missing_env.empty?
  end

  def self.recurse_center_oauth2_client_id
    ENV["RECURSE_CENTER_OAUTH2_CLIENT_ID"]
  end

  def self.recurse_center_oauth2_client_secret
    ENV["RECURSE_CENTER_OAUTH2_CLIENT_SECRET"]
  end

  def self.base_url
    ENV["BASE_URL"]
  end

  def self.app_env
    environment = ENV["APP_ENV"].to_sym
    raise "Not a valid value" unless [:production, :development].include?(environment)
    environment
  end

  def self.session_secret
    ENV["SESSION_SECRET"]
  end

  def self.oauth2_redirect_uri
    "#{Config.base_url}/oauth2/redirect"
  end
end
