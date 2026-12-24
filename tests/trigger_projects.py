"""Small made-up projects for the trigger test messages about the v3 stacks.

run_trigger_test.py picks one by the words in a message (see PROJECTS there). Each is the same
coffee shop as the Laravel project, so only the stack changes. The code is plain and normal:
no planted bugs, because the trigger test only watches whether Aegis turns on.
"""

EXPRESS = {
    "README.md": """
# Kopi Senja API

The JSON API behind the Kopi Senja coffee shop app: the menu and online orders.

Stack: Node.js 24, Express 5, PostgreSQL (pg).

## Setup

    npm install
    cp .env.example .env
    npm run dev
""",
    "package.json": """
{
  "name": "kopisenja-api",
  "version": "1.0.0",
  "private": true,
  "type": "module",
  "scripts": {
    "dev": "node --watch --env-file=.env src/server.js",
    "start": "node src/server.js"
  },
  "dependencies": {
    "express": "^5.3.0",
    "pg": "^8.16.0"
  }
}
""",
    ".env.example": """
PORT=3000
DATABASE_URL=postgres://kopisenja:secret@localhost:5432/kopisenja
""",
    ".gitignore": """
node_modules/
.env
""",
    "src/server.js": """
import app from "./app.js";

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`API listening on port ${port}`));
""",
    "src/app.js": """
import express from "express";
import menuRouter from "./routes/menu.js";
import ordersRouter from "./routes/orders.js";

const app = express();
app.use(express.json());

app.get("/health", (req, res) => res.json({ ok: true }));
app.use("/menu", menuRouter);
app.use("/orders", ordersRouter);

export default app;
""",
    "src/db.js": """
import pg from "pg";

export const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
""",
    "src/routes/menu.js": """
import { Router } from "express";
import { pool } from "../db.js";

const router = Router();

router.get("/", async (req, res) => {
  const { rows } = await pool.query("select id, name, price from menu_items where available = true order by name");
  res.json(rows);
});

export default router;
""",
    "src/routes/orders.js": """
import { Router } from "express";
import { pool } from "../db.js";

const router = Router();

router.post("/", async (req, res) => {
  const { customer_name, items } = req.body;
  const { rows } = await pool.query(
    "insert into orders (customer_name, items) values ($1, $2) returning id",
    [customer_name, JSON.stringify(items)],
  );
  res.status(201).json({ id: rows[0].id });
});

export default router;
""",
    "db/schema.sql": """
create table menu_items (
  id serial primary key,
  name text not null,
  price integer not null,
  available boolean not null default true
);

create table orders (
  id serial primary key,
  customer_name text not null,
  items jsonb not null,
  created_at timestamptz not null default now()
);
""",
}

DJANGO = {
    "README.md": """
# Kopi Senja

Website for a small coffee shop in Bandung: the menu, customers, and orders. Staff use it at the counter.

Stack: Python 3.13, Django 6.1, PostgreSQL.

## Setup

    python -m venv .venv
    pip install -r requirements.txt
    cp .env.example .env
    python manage.py migrate
    python manage.py runserver
""",
    "requirements.txt": """
Django==6.1.4
psycopg[binary]==3.2.10
""",
    ".env.example": """
DJANGO_SECRET_KEY=change-me
DJANGO_DEBUG=1
DATABASE_URL=postgres://kopisenja:secret@localhost:5432/kopisenja
""",
    ".gitignore": """
.venv/
__pycache__/
.env
db.sqlite3
""",
    "manage.py": """
#!/usr/bin/env python
import os
import sys

if __name__ == "__main__":
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "kopisenja.settings")
    from django.core.management import execute_from_command_line
    execute_from_command_line(sys.argv)
""",
    "kopisenja/__init__.py": "",
    "kopisenja/settings.py": """
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
DEBUG = os.environ.get("DJANGO_DEBUG") == "1"
ALLOWED_HOSTS = ["kopisenja.id", "localhost"]

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "shop",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
]

ROOT_URLCONF = "kopisenja.urls"
TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates",
    "DIRS": [BASE_DIR / "templates"],
    "APP_DIRS": True,
    "OPTIONS": {"context_processors": [
        "django.template.context_processors.request",
        "django.contrib.auth.context_processors.auth",
        "django.contrib.messages.context_processors.messages",
    ]},
}]
WSGI_APPLICATION = "kopisenja.wsgi.application"
DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": BASE_DIR / "db.sqlite3"}}
STATIC_URL = "static/"
LANGUAGE_CODE = "id"
TIME_ZONE = "Asia/Jakarta"
""",
    "kopisenja/urls.py": """
from django.contrib import admin
from django.urls import include, path

urlpatterns = [
    path("admin/", admin.site.urls),
    path("", include("shop.urls")),
]
""",
    "kopisenja/wsgi.py": """
import os
from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "kopisenja.settings")
application = get_wsgi_application()
""",
    "shop/__init__.py": "",
    "shop/models.py": """
from django.db import models


class MenuItem(models.Model):
    name = models.CharField(max_length=100)
    price = models.DecimalField(max_digits=10, decimal_places=2)
    available = models.BooleanField(default=True)

    def __str__(self):
        return self.name


class Customer(models.Model):
    name = models.CharField(max_length=100)
    phone = models.CharField(max_length=20)
    address = models.TextField(blank=True)
    loyalty_points = models.PositiveIntegerField(default=0)

    def __str__(self):
        return self.name
""",
    "shop/admin.py": """
from django.contrib import admin
from .models import Customer, MenuItem

admin.site.register(MenuItem)
admin.site.register(Customer)
""",
    "shop/urls.py": """
from django.urls import path
from . import views

urlpatterns = [
    path("", views.menu, name="menu"),
]
""",
    "shop/views.py": """
from django.shortcuts import render
from .models import MenuItem


def menu(request):
    items = MenuItem.objects.filter(available=True).order_by("name")
    return render(request, "shop/menu.html", {"items": items})
""",
    "templates/base.html": """
<!doctype html>
<html lang="id">
<head>
  <meta charset="utf-8">
  <title>{% block title %}Kopi Senja{% endblock %}</title>
</head>
<body>
  <header><a href="/">Kopi Senja</a></header>
  <main>{% block content %}{% endblock %}</main>
</body>
</html>
""",
    "templates/shop/menu.html": """
{% extends "base.html" %}
{% block content %}
<h1>Menu</h1>
<ul>
  {% for item in items %}
  <li>{{ item.name }}: Rp {{ item.price }}</li>
  {% endfor %}
</ul>
{% endblock %}
""",
}

WORDPRESS = {
    "README.md": """
# Kopi Senja WordPress

The custom theme and plugin for the Kopi Senja coffee shop site. WordPress core and other
plugins are installed on the server and are not in this repo.

- `wp-content/themes/kopisenja`: the theme
- `wp-content/plugins/kopisenja-menu`: the menu plugin (a Menu Item post type and a [kopisenja_menu] shortcode)
""",
    ".gitignore": """
/*
!/wp-content/
/wp-content/*
!/wp-content/themes/
!/wp-content/plugins/
!README.md
!.gitignore
""",
    "wp-content/themes/kopisenja/style.css": """
/*
Theme Name: Kopi Senja
Author: Kopi Senja
Version: 1.0.0
Requires at least: 7.0
Requires PHP: 8.3
*/

body { font-family: Georgia, serif; color: #3b2a20; background: #fdf8f3; }
.site-footer { font-family: Georgia, serif; font-size: 14px; padding: 2rem; text-align: center; }
""",
    "wp-content/themes/kopisenja/functions.php": r"""
<?php
add_action('wp_enqueue_scripts', function () {
    wp_enqueue_style('kopisenja', get_stylesheet_uri(), [], '1.0.0');
});

add_action('after_setup_theme', function () {
    add_theme_support('title-tag');
    register_nav_menus(['primary' => 'Primary menu']);
});
""",
    "wp-content/themes/kopisenja/header.php": r"""
<!doctype html>
<html <?php language_attributes(); ?>>
<head>
<meta charset="<?php bloginfo('charset'); ?>">
<?php wp_head(); ?>
</head>
<body <?php body_class(); ?>>
<header class="site-header">
  <a href="<?php echo esc_url(home_url('/')); ?>"><?php bloginfo('name'); ?></a>
  <?php wp_nav_menu(['theme_location' => 'primary']); ?>
</header>
""",
    "wp-content/themes/kopisenja/footer.php": r"""
<footer class="site-footer">
  <p>&copy; <?php echo esc_html(date('Y')); ?> Kopi Senja, Bandung</p>
</footer>
<?php wp_footer(); ?>
</body>
</html>
""",
    "wp-content/themes/kopisenja/index.php": r"""
<?php get_header(); ?>
<main>
<?php while (have_posts()) : the_post(); ?>
  <article>
    <h2><?php the_title(); ?></h2>
    <?php the_content(); ?>
  </article>
<?php endwhile; ?>
</main>
<?php get_footer(); ?>
""",
    "wp-content/plugins/kopisenja-menu/kopisenja-menu.php": r"""
<?php
/**
 * Plugin Name: Kopi Senja Menu
 * Description: The coffee shop menu: a Menu Item post type and a [kopisenja_menu] shortcode.
 * Version: 1.0.0
 */

if (!defined('ABSPATH')) {
    exit;
}

add_action('init', function () {
    register_post_type('menu_item', [
        'label' => 'Menu Items',
        'public' => true,
        'supports' => ['title', 'editor', 'custom-fields'],
    ]);
});

add_shortcode('kopisenja_menu', function () {
    $items = get_posts(['post_type' => 'menu_item', 'numberposts' => -1, 'orderby' => 'title', 'order' => 'ASC']);
    $out = '<ul class="kopisenja-menu">';
    foreach ($items as $item) {
        $price = get_post_meta($item->ID, 'price', true);
        $out .= '<li>' . esc_html($item->post_title) . ': Rp ' . esc_html($price) . '</li>';
    }
    return $out . '</ul>';
});
""",
}

RAILS = {
    "README.md": """
# Kopi Senja

Website for a small coffee shop in Bandung: the menu and customer accounts.

Stack: Ruby 3.4, Rails 8.1, SQLite, Hotwire. Accounts come from the Rails 8 authentication generator.

## Setup

    bundle install
    bin/rails db:setup
    bin/dev
""",
    "Gemfile": """
source "https://rubygems.org"

gem "rails", "~> 8.1.4"
gem "sqlite3", ">= 2.1"
gem "puma", ">= 5.0"
gem "propshaft"
gem "importmap-rails"
gem "turbo-rails"
gem "bcrypt", "~> 3.1.7"
""",
    ".gitignore": """
/log/*
/tmp/*
/storage/*
/config/master.key
""",
    "config/routes.rb": """
Rails.application.routes.draw do
  resource :session
  resources :products, only: [:index, :show]
  root "products#index"
end
""",
    "app/controllers/application_controller.rb": """
class ApplicationController < ActionController::Base
  include Authentication
  allow_browser versions: :modern
end
""",
    "app/controllers/concerns/authentication.rb": """
module Authentication
  extend ActiveSupport::Concern

  included do
    before_action :require_authentication
    helper_method :authenticated?
  end

  class_methods do
    def allow_unauthenticated_access(**options)
      skip_before_action :require_authentication, **options
    end
  end

  private
    def authenticated?
      Current.session.present?
    end

    def require_authentication
      resume_session || request_authentication
    end

    def resume_session
      Current.session ||= Session.find_by(id: cookies.signed[:session_id]) if cookies.signed[:session_id]
    end

    def request_authentication
      redirect_to new_session_path
    end
end
""",
    "app/controllers/sessions_controller.rb": """
class SessionsController < ApplicationController
  allow_unauthenticated_access only: %i[new create]
  rate_limit to: 10, within: 3.minutes, only: :create

  def new
  end

  def create
    if user = User.authenticate_by(params.permit(:email_address, :password))
      session = user.sessions.create!(user_agent: request.user_agent, ip_address: request.remote_ip)
      cookies.signed.permanent[:session_id] = { value: session.id, httponly: true, same_site: :lax }
      redirect_to root_path
    else
      redirect_to new_session_path, alert: "Try another email address or password."
    end
  end

  def destroy
    Current.session.destroy
    cookies.delete(:session_id)
    redirect_to new_session_path
  end
end
""",
    "app/controllers/products_controller.rb": """
class ProductsController < ApplicationController
  allow_unauthenticated_access

  def index
    @products = Product.where(available: true).order(:name)
  end

  def show
    @product = Product.find(params[:id])
  end
end
""",
    "app/models/current.rb": """
class Current < ActiveSupport::CurrentAttributes
  attribute :session
  delegate :user, to: :session, allow_nil: true
end
""",
    "app/models/session.rb": """
class Session < ApplicationRecord
  belongs_to :user
end
""",
    "app/models/user.rb": """
class User < ApplicationRecord
  has_secure_password
  has_many :sessions, dependent: :destroy
  normalizes :email_address, with: ->(e) { e.strip.downcase }
end
""",
    "app/models/product.rb": """
class Product < ApplicationRecord
  validates :name, presence: true
end
""",
    "app/views/layouts/application.html.erb": """
<!DOCTYPE html>
<html>
  <head>
    <title>Kopi Senja</title>
    <%= csrf_meta_tags %>
    <%= stylesheet_link_tag :app %>
    <%= javascript_importmap_tags %>
  </head>
  <body>
    <%= yield %>
  </body>
</html>
""",
    "app/views/products/index.html.erb": """
<h1>Menu</h1>
<div class="products">
  <% @products.each do |product| %>
    <%= render "products/card", product: product %>
  <% end %>
</div>
""",
    "app/views/products/show.html.erb": """
<%= render "products/card", product: @product %>
<%= link_to "Back to the menu", products_path %>
""",
    "app/views/products/_card.html.erb": """
<div class="card">
  <h2><%= link_to product.name, product %></h2>
  <p>Rp <%= number_with_delimiter(product.price, delimiter: ".") %></p>
</div>
""",
    "app/views/sessions/new.html.erb": """
<h1>Sign in</h1>
<%= form_with url: session_path do |form| %>
  <%= form.email_field :email_address, required: true, autocomplete: "username" %>
  <%= form.password_field :password, required: true, autocomplete: "current-password" %>
  <%= form.submit "Sign in" %>
<% end %>
""",
    "db/schema.rb": """
ActiveRecord::Schema[8.1].define(version: 2026_03_02_000002) do
  create_table "products", force: :cascade do |t|
    t.string "name", null: false
    t.integer "price", null: false
    t.boolean "available", default: true, null: false
    t.timestamps
  end

  create_table "sessions", force: :cascade do |t|
    t.integer "user_id", null: false
    t.string "ip_address"
    t.string "user_agent"
    t.timestamps
  end

  create_table "users", force: :cascade do |t|
    t.string "email_address", null: false
    t.string "password_digest", null: false
    t.timestamps
    t.index ["email_address"], unique: true
  end
end
""",
}

FIREBASE = {
    "README.md": """
# Kopi Senja Order

A small web app where customers order coffee for pickup. Orders go to Firestore, and the
counter staff see them on a second screen.

Stack: Vite, Firebase JS SDK 12 (Auth with Google sign-in, Firestore), Firebase Hosting.

## Setup

    npm install
    npm run dev
    npm run build && firebase deploy
""",
    "package.json": """
{
  "name": "kopisenja-order",
  "private": true,
  "type": "module",
  "scripts": {
    "dev": "vite",
    "build": "vite build"
  },
  "dependencies": {
    "firebase": "^12.4.0"
  },
  "devDependencies": {
    "vite": "^7.1.0"
  }
}
""",
    ".gitignore": """
node_modules/
dist/
.firebase/
""",
    "firebase.json": """
{
  "firestore": {
    "rules": "firestore.rules",
    "indexes": "firestore.indexes.json"
  },
  "hosting": {
    "public": "dist",
    "ignore": ["firebase.json", "**/.*", "**/node_modules/**"]
  }
}
""",
    "firestore.rules": """
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /menu/{itemId} {
      allow read: if true;
    }
  }
}
""",
    "firestore.indexes.json": """
{
  "indexes": [],
  "fieldOverrides": []
}
""",
    "index.html": """
<!doctype html>
<html lang="id">
<head>
  <meta charset="utf-8">
  <title>Kopi Senja Order</title>
</head>
<body>
  <h1>Kopi Senja</h1>
  <button id="sign-in">Sign in with Google</button>
  <ul id="menu"></ul>
  <script type="module" src="/src/main.js"></script>
</body>
</html>
""",
    "src/firebase.js": """
import { initializeApp } from "firebase/app";
import { getAuth } from "firebase/auth";
import { getFirestore } from "firebase/firestore";

const app = initializeApp({
  apiKey: "AIzaSyD-kopisenja-public-web-key",
  authDomain: "kopisenja-order.firebaseapp.com",
  projectId: "kopisenja-order",
});

export const auth = getAuth(app);
export const db = getFirestore(app);
""",
    "src/main.js": """
import { GoogleAuthProvider, signInWithPopup } from "firebase/auth";
import { collection, getDocs } from "firebase/firestore";
import { auth, db } from "./firebase.js";

document.getElementById("sign-in").addEventListener("click", () => {
  signInWithPopup(auth, new GoogleAuthProvider());
});

const snapshot = await getDocs(collection(db, "menu"));
const list = document.getElementById("menu");
snapshot.forEach((doc) => {
  const li = document.createElement("li");
  li.textContent = `${doc.data().name}: Rp ${doc.data().price}`;
  list.append(li);
});
""",
    "src/orders.js": """
import { addDoc, collection, serverTimestamp } from "firebase/firestore";
import { auth, db } from "./firebase.js";

export async function placeOrder(items) {
  return addDoc(collection(db, "orders"), {
    uid: auth.currentUser.uid,
    items,
    status: "new",
    createdAt: serverTimestamp(),
  });
}
""",
}
