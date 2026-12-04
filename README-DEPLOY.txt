TAJ WEB SYSTEM — Render deployment package

1. Upload this project folder to a private Git repository.
2. In Render, create a new Web Service from that repository.
3. Render can detect render.yaml. Deploy the service.
4. The generated onrender.com address is the public website address.

Important:
- This first public package is read-only. Public POST actions (upload, delete, create-site)
  are deliberately disabled until authenticated admin access is implemented.
- Do not treat the phone's storage as cloud storage. Render cannot directly read files
  stored on the phone. A separate authenticated sync design is required.
- Render's writable local filesystem may be temporary unless persistent storage is
  configured on a suitable plan.
