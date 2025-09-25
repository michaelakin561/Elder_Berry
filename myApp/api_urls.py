from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .views import WebsiteViewSet, ScanReportViewSet, VulnerabilityViewSet, ScanViewSet

router = DefaultRouter()
router.register(r'websites', WebsiteViewSet, basename='website')
router.register(r'scan-reports', ScanReportViewSet, basename='scanreport')
router.register(r'vulnerabilities', VulnerabilityViewSet, basename='vulnerability')
router.register(r'scan', ScanViewSet, basename='scan')

urlpatterns = [
    path('', include(router.urls)),
]