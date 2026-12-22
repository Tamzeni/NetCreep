import re

from django import forms
from django.core.exceptions import ValidationError
from django.db.models import Q

from .detect import parse_block_value
from .models import AgentStatus, Alert, Config, Device, Rule

PROTOCOLS = ("TCP", "UDP", "ICMP", "ARP", "OTHER")


class PacketFilter(forms.Form):
    address = forms.CharField(
        required=False,
        max_length=45,
        widget=forms.TextInput(attrs={"placeholder": "192.168.1.20 or 192.168."}),
    )
    port = forms.IntegerField(required=False, min_value=0, max_value=65535)
    protocol = forms.ChoiceField(required=False, choices=[("", "Any"), *((p, p) for p in PROTOCOLS)])

    def clean_address(self):
        address = self.cleaned_data["address"].strip().lower()
        if not re.fullmatch(r"[0-9a-f:.]*", address):
            raise ValidationError("Enter an address or the start of one.")
        return address

    def apply(self, packets):
        """Narrows the packets down. An invalid field is reported by the form and left out here."""
        data = self.cleaned_data if self.is_bound and self.is_valid() else getattr(self, "cleaned_data", {})
        if address := data.get("address"):
            packets = packets.filter(Q(source__startswith=address) | Q(destination__startswith=address))
        if (port := data.get("port")) is not None:
            packets = packets.filter(Q(source_port=port) | Q(destination_port=port))
        if protocol := data.get("protocol"):
            packets = packets.filter(protocol=protocol)
        return packets


class DeviceForm(forms.ModelForm):
    class Meta:
        model = Device
        fields = ["name", "known"]
        labels = {"known": "I know this device"}


class RuleForm(forms.ModelForm):
    class Meta:
        model = Rule
        fields = ["metric", "threshold", "minutes", "severity"]
        labels = {"metric": "When", "threshold": "Reaches", "minutes": "For minutes"}


class AlertForm(forms.ModelForm):
    class Meta:
        model = Alert
        fields = ["notes"]
        widgets = {"notes": forms.Textarea(attrs={"rows": 2})}


class ConfigForm(forms.ModelForm):
    interfaces = forms.MultipleChoiceField(
        required=False,
        widget=forms.CheckboxSelectMultiple,
        help_text="None ticked means the one that leads to the internet.",
    )

    class Meta:
        model = Config
        fields = ["interfaces", "bpf", "record_sites", "max_packets", "keep_days"]
        labels = {
            "record_sites": "Record the names of the sites devices visit",
            "max_packets": "Packets to keep",
            "keep_days": "Days of history to keep",
        }
        help_texts = {
            "bpf": "tcpdump syntax, for example: not port 22. Empty captures everything.",
            "max_packets": "The oldest go first. Charts keep their totals.",
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        names = dict.fromkeys([*AgentStatus.load().available, *self.instance.interfaces])
        self.fields["interfaces"].choices = [(name, name) for name in names]

    def clean_bpf(self):
        # This text reaches a process with administrator rights, so only what filters are made of.
        bpf = self.cleaned_data["bpf"].strip()
        if not re.fullmatch(r"[\w\s.:/()<>=!&|\[\]+*-]*", bpf, re.ASCII):
            raise ValidationError("That has characters a capture filter never needs.")
        return bpf


class BlockForm(forms.Form):
    entries = forms.CharField(
        label="Add addresses, networks or domains",
        widget=forms.Textarea(attrs={"rows": 4, "placeholder": "203.0.113.7\n198.51.100.0/24\nads.example.com"}),
        help_text="One per line. Lists in hosts file format work too. A domain covers its subdomains.",
    )

    def clean_entries(self):
        values, wrong = set(), []
        for number, line in enumerate(self.cleaned_data["entries"].splitlines(), 1):
            words = line.partition("#")[0].split()
            if not words:
                continue
            try:
                values.add(parse_block_value(words[-1]))
            except ValueError as error:
                wrong.append(f"Line {number}: {error}")
        if wrong:
            raise ValidationError(wrong[:5])
        return values
