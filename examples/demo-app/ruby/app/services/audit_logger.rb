# Servicio de ejemplo con fuga deliberada de PII en logs.
class AuditLogger
  def self.login(user)
    Rails.logger.info "login rut=#{user.rut} email=#{user.email}"
  end

  def self.clean_event(user)
    Rails.logger.info "login ok user_id=#{user.id}"
  end
end
