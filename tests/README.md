
| **Filename** | **Test output** | **Reason for output** |
| :--- | :---: | ---: |
| invalid-date-format.json | Invalid | Request has date formatted incorrectly |
| invalid-duplicate-controls.json | Invalid | Request has one control listed repeatedly |
| invalid-id-as-string.json | Invalid | Request ID input as string instead of integer |
| invalid-impossible-date.json | Invalid | Request contains impossible date |
| invalid-missing-approver.json | Invalid | Approved request missing approver name |
| invalid-missing-compensation.json | Invalid | Request contains an empty compensating_controls array |
| invalid-missing-rejection-date | Invalid | Rejected request missing date of rejection |
| invalid-missing-review-date.json | Invalid | Request missing review date |
| invalid-missing-status.json | Invalid | Request missing status information |
| invalid-misspelled-field.json | Invalid | Request contains a misspelled field name |
| invalid-risk-rating.json | Invalid | Request contains a risk rating outside of the acceptable range |
| invalid-status-format.json | Invalid | Rejected request does not contain a rejection date |
| valid.approved.json | Valid | Approved request passes the schema |
| valid.submitted.json | Valid | Submitted request passes the schema |