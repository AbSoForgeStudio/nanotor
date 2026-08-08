"""
URL configuration for nanotor_project project.
"""

from django.urls import include, path

urlpatterns = [
    path("", include("nanotor.urls")),
]
