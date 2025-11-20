require "bundler/setup"
require "sinatra/base"
require "recurse_center"
require "securerandom"
require_relative "./config"
require_relative "./recurse_oauth_client"


class App < Sinatra::Application
  set :environment, Config.app_env

  enable :sessions
  set :sessions, httponly: true

  # Used to sign cookie session data with HMAC: https://sinatrarb.com/intro.html#session-secret-security
  set :session_secret, Config.session_secret

  get "/" do
    if session[:user]
      "Logged in as #{session[:user][:name]}. <a href=/nights>nights</a> <a href=/logout>log out</a>"
    else
      "<a href=/login>login</a>"
    end
  end
  
  get "/logout" do
    session.clear
    redirect back
  end

  get "/login" do
    # prevent CSRF with state
    oauth2_state = SecureRandom.hex(32)
    session[:oauth2_state] = oauth2_state

    # prevent code interception with pkce, if supported (OAuth 2.1). I don't think RC API supports?
    oauth2_pkce_verifier, oauth2_pkce_challenge = RecurseOAuthClient.code_verifier_and_challenge
    session[:oauth2_pkce_verifier] = oauth2_pkce_verifier

    redirect RecurseOAuthClient.authorize_url(state: oauth2_state, code_challenge: oauth2_pkce_challenge)
  end

  get "/nights" do
    access_token = session[:user][:access_token]
    user_id = session[:user][:id]

    halt 400, "not logged in" unless user_id && access_token

    rc_api = RecurseCenter::Client.new(api_key: access_token)
    recent_visits = rc_api.hub_visits.list(person_id: user_id, start_date: Date.today - 365)

    late_visits = recent_visits.select do |visit|
      visit.created_at.hour >= 0 && visit.created_at.hour < 5
    end

    last_visits_60_days = late_visits.select do |visit|
      visit.date >= Date.today - 60
    end

    last_visits_30_days = late_visits.select do |visit|
      visit.date >= Date.today - 30
    end

    "<h1>#{late_visits.count} late nights in the last year</h1>" + \
    "<h1>#{last_visits_60_days.count} late nights in the last 60 days</h1>" + \
    "<h1>#{last_visits_30_days.count} late nights in the last 30 days</h1>"
  end

  get "/nights/json" do
    access_token = session[:user][:access_token]
    user_id = session[:user][:id]

    halt 400, "not logged in" unless user_id && access_token

    rc_api = RecurseCenter::Client.new(api_key: access_token)
    recent_visits = rc_api.hub_visits.list(person_id: user_id, start_date: Date.today - 365)

    late_visits = recent_visits.select do |visit|
      visit.created_at.hour >= 0 && visit.created_at.hour < 5
    end

    late_visits.map {|v| {date: v[:date], value: 1}}.to_json
  end

  get "/oauth2/redirect" do
    auth_code = params["code"]
    # Need to be careful to use localhost vs 127.0.0.1 consistently because of sameSite cookies.
    halt 400, "Invalid OAuth2 state" unless params[:state] == session[:oauth2_state]

    access = RecurseOAuthClient.get_token(code: auth_code, code_verifier: session[:oauth2_pkce_verifier])

    if access.expired?
      access = access.refresh
    end

    rc_api = RecurseCenter::Client.new(api_key: access.token)
    current_profile = rc_api.profiles.retrieve_current
    user = {
      name: "#{current_profile.first_name} #{current_profile.last_name}",
      id: current_profile.id,
      access_token: access.token
    }
    session[:user] = user

    # require 'pry'; binding.pry
    redirect back
  end
end