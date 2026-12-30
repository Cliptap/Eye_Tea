# Controlador de administración de ejemplo.
class Admin::UsersController < ApplicationController
  def index
    @users = User.all
    render json: @users.map { |u| { email: u.email, rut: u.rut } }
  end
end
