from django.urls import path

from . import views

app_name = "passkey_auth"

urlpatterns = [
    path("", views.passkey_list, name="list"),
    path("<int:pk>/", views.passkey_delete, name="delete"),
    path("manage/", views.manage, name="manage"),
    path("registration/begin/", views.registration_begin, name="registration_begin"),
    path("registration/complete/", views.registration_complete, name="registration_complete"),
    path("authentication/begin/", views.authentication_begin, name="authentication_begin"),
    path("authentication/complete/", views.authentication_complete, name="authentication_complete"),
]
