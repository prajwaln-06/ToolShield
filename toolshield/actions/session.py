"""Monotonic session taint shared by the action engine, hook, gateway and broker."""
from dataclasses import dataclass, asdict

@dataclass
class SessionFlags:
    saw_private: bool = False
    saw_untrusted: bool = False
    can_egress: bool = False
    asks: int = 0
    incomplete: bool = False

    def observe(self, *, private=False, untrusted=False, egress=False):
        self.saw_private |= bool(private)
        self.saw_untrusted |= bool(untrusted)
        self.can_egress |= bool(egress)

    def check_egress(self):
        self.observe(egress=True)
        if self.incomplete:
            return ("DENY", "SESSION_INCOMPLETE", "Session state is incomplete; operator review required.")
        if self.saw_private and self.saw_untrusted:
            return ("DENY", "SESSION_TRIFECTA", "Private data and untrusted input share this session; egress is denied.")
        return None

    def to_dict(self):
        return asdict(self)

    @classmethod
    def from_dict(cls, data):
        if (not isinstance(data, dict) or set(data) - set(cls.__dataclass_fields__) or
                any(type(data.get(k, False)) is not bool for k in ("saw_private", "saw_untrusted", "can_egress", "incomplete")) or
                type(data.get("asks", 0)) is not int or data.get("asks", 0) < 0):
            return cls(incomplete=True)
        return cls(**data)
