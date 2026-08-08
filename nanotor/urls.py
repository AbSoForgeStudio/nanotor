"""URL configuration for NanoTor Lab."""

from django.contrib import admin
from django.urls import path

from . import views

urlpatterns = [
    path("admin/", admin.site.urls),
    path("", views.index, name="index"),
    path("tools/", views.tools_page, name="tools_page"),
    path("tool/<slug:tool_id>/", views.tool_page, name="tool_page"),
    path("learn/", views.learn_page, name="learn_page"),
    path("learn/<slug:module_id>/", views.module_page, name="module_page"),
    path("learn/<slug:module_id>/<slug:lesson_id>/", views.lesson_page, name="lesson_page"),
    path("glossary/", views.glossary_page, name="glossary_page"),
    path("ctf/", views.ctf_page, name="ctf_page"),
    path("ctf/lab/hidden-source/", views.ctf_hidden_source, name="ctf_hidden_source"),
    path("about/", views.about_page, name="about_page"),
    path("terms/", views.terms_page, name="terms_page"),
    path("privacy/", views.privacy_page, name="privacy_page"),
    path("login/", views.login_view, name="login"),
    path("register/", views.register_view, name="register"),
    path("logout/", views.logout_view, name="logout"),
    path("api/ctf/verify", views.api_ctf_verify, name="api_ctf_verify"),
    path("api/stats", views.api_stats, name="api_stats"),
]

handler404 = "nanotor.views.handler404"
handler403 = "nanotor.views.handler403"
