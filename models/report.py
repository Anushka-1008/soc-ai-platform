class Report:
    def __init__(self, alert, explanation):
        self.alert = alert
        self.explanation = explanation

    def to_dict(self):
        return {
            "alert": self.alert,
            "explanation": self.explanation
        }