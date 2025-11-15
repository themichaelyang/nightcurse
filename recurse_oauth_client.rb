require "bundler/setup"
require "securerandom"
require "oauth2"
require_relative "./config"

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
