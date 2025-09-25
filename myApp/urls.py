from django.http import HttpResponse
from django.urls import path, include
from . import views
from .views import trigger_scan, api_login

urlpatterns = [
    # Custom API endpoints
    path('api/websites/<int:website_id>/scan/', views.trigger_scan, name='trigger_scan'),
    path('api/websites/<int:website_id>/trigger-scan/', views.trigger_scan, name='trigger_scan_alt'),
    path('api/websites/<int:website_id>/scan-status/', views.scan_status, name='scan_status'),
    path('api/login/', views.api_login, name='api_login'),
    
    # Traditional Django views
    path('', views.index, name='index'),
    path('websites/', views.website_list, name='website_list'),
    path('websites/add/', views.add_website, name='add_website'),
    path('websites/<int:website_id>/reports/', views.scan_reports, name='scan_reports'),
    path('scan_reports/<int:website_id>/', views.scan_reports, name='scan_reports_alt'),
    
    # Authentication
    path('login/', views.custom_login, name='login'),
    path('accounts/', include('django.contrib.auth.urls'))
]