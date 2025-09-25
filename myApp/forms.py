from django import forms
from .models import Website

class WebsiteForm(forms.ModelForm):
    class Meta:
        model = Website
        fields = ['name', 'url']
        widgets = {
            'name': forms.TextInput(attrs={'placeholder': 'Website Name', 'class': 'form-control'}),
            'url': forms.URLInput(attrs={'placeholder': 'https://example.com', 'class': 'form-control'})
        }