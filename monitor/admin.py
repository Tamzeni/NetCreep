from django.contrib import admin

# The admin is only here to manage user accounts, which Django registers itself.
admin.site.site_header = admin.site.site_title = "NetCreep accounts"
admin.site.index_title = "Users"
admin.site.site_url = "/"
