require "bundler/setup"
require "sinatra/base"
require "dotenv"
require "oauth2"
require "recurse_center"
require "securerandom"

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

Dotenv.load
Config.validate!

module RecurseOAuthClient
  @client = OAuth2::Client.new(
    Config.recurse_center_oauth2_client_id, 
    Config.recurse_center_oauth2_client_secret, 
    site: "https://www.recurse.com",
    redirect_uri: Config.oauth2_redirect_uri
  )

  def self.code_verifier_and_challenge
    verifier = SecureRandom.urlsafe_base64(64)
    [verifier, code_challenge(verifier)]
  end

  def self.code_challenge(verifier)
    Base64.urlsafe_encode64(
      Digest::SHA256.digest(verifier),
      padding: false
    )
  end

  # recurse.com/oauth/authorize
  def self.authorize_url(state:, code_challenge:)
    @client.auth_code.authorize_url(
      state: state,
      code_challenge: code_challenge, 
      code_challenge_method: "S256",
    )
  end

  def self.get_token(code:, code_verifier:)
    @client.auth_code.get_token(
      code,
      redirect_uri: Config.oauth2_redirect_uri,
      code_verifier: code_verifier
    )
  end
end

class App < Sinatra::Application
  set :environment, Config.app_env
  enable :sessions
  set :sessions, httponly: true

  # Used to sign cookie session data with HMAC: https://sinatrarb.com/intro.html#session-secret-security
  set :session_secret, Config.session_secret

  get "/" do
    if session[:user]
      "Logged in as #{session[:user][:name]}. <a href=/logout>log out</a>"
    else
      "<a href=/login>login</a>"
    end
  end
  
  get "/logout" do
    session.delete(:user)
    redirect back
  end

  get "/login" do
    # prevent CSRF with state
    oauth2_state = SecureRandom.hex(32)
    session[:oauth2_state] = oauth2_state
    # puts 'login'
    # puts session.to_h

    # prevent code interception with pkce, if supported (OAuth 2.1)
    oauth2_pkce_verifier, oauth2_pkce_challenge = RecurseOAuthClient.code_verifier_and_challenge
    session[:oauth2_pkce_verifier] = oauth2_pkce_verifier

    redirect RecurseOAuthClient.authorize_url(state: oauth2_state, code_challenge: oauth2_pkce_challenge)
  end

  get "/oauth2/redirect" do
    auth_code = params["code"]
    # puts "redirected..."
    # puts session.to_h
    halt 400, "Invalid OAuth2 state" unless params[:state] == session[:oauth2_state]

    access = RecurseOAuthClient.get_token(code: auth_code, code_verifier: session[:oauth2_pkce_verifier])
    # puts access.inspect

    if access.expired?
      access = access.refresh
    end

    rc_api = RecurseCenter::Client.new(api_key: access.token)
    current_profile = rc_api.profiles.retrieve_current
    user = {
      name: "#{current_profile.first_name} #{current_profile.last_name}"
    }
    session[:user] = user

    redirect back
    # require 'pry'; binding.pry
  end
end

App.run!