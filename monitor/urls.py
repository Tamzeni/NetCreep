from django.urls import path

from . import views

urlpatterns = [
    path("", views.dashboard, name="dashboard"),
    path("devices/", views.devices, name="devices"),
    path("devices/<int:pk>/", views.device, name="device"),
    path("devices/<int:pk>/forget/", views.forget_device, name="forget_device"),
    path("traffic/", views.traffic, name="traffic"),
    path("sites/", views.sites, name="sites"),
    path("packets/", views.packets, name="packets"),
    path("packets/export.<str:kind>", views.export_packets, name="export_packets"),
    path("alerts/", views.alerts, name="alerts"),
    path("alerts/resolve-all/", views.resolve_all, name="resolve_all"),
    path("alerts/<int:pk>/", views.alert_action, name="alert_action"),
    path("system/", views.system, name="system"),
    path("settings/", views.settings_page, name="settings"),
    path("settings/pause/", views.pause, name="pause"),
    path("settings/rules/<int:pk>/delete/", views.delete_rule, name="delete_rule"),
    path("settings/blocklist/<int:pk>/delete/", views.delete_block, name="delete_block"),
    path("settings/test-notification/", views.test_notification, name="test_notification"),
    path("api/live/", views.live, name="live"),
    path("api/charts/", views.charts, name="charts"),
]
