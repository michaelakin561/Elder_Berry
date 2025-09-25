"""
from django.core.management.base import BaseCommand
from myApp.models import Website
from myApp.views import trigger_scan
from django.test import RequestFactory

class Command(BaseCommand):
    help = 'Run vulnerability scan for a website'

    def add_arguments(self, parser):
        parser.add_argument('website_id', type=int, help='Website ID to scan')

    def handle(self, *args, **options):
        website_id = options['website_id']
        
        try:
            website = Website.objects.get(id=website_id)
            self.stdout.write(f'Starting scan for {website.name} ({website.url})')
            
            # Create a fake request for the API view
            factory = RequestFactory()
            request = factory.post(f'/api/scan/{website_id}/')
            
            # Call the scan function
            response = trigger_scan(request, website_id)
            
            if response.status_code == 200:
                self.stdout.write(
                    self.style.SUCCESS(f'Scan completed successfully for {website.name}')
                )
            else:
                self.stdout.write(
                    self.style.ERROR(f'Scan failed: {response.data}')
                )
                
        except Website.DoesNotExist:
            self.stdout.write(
                self.style.ERROR(f'Website with ID {website_id} does not exist')
            )
        except Exception as e:
            self.stdout.write(
                self.style.ERROR(f'Error during scan: {str(e)}')
            )
"""
