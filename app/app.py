from flask import Flask, request

app = Flask(__name__)

@app.route('/search')
def search():
    query = request.args.get('q', '')
    return f"<h1>Search Results for: {query}</h1>"

@app.route('/profile')
def profile():
    return "<h1>User Profile</h1><p>Welcome to your profile page</p>"

@app.route('/')
def index():
    return """
    <h1>My App</h1>
    <p>Welcome to my application</p>
    <ul>
        <li><a href="/search?q=test">Search</a></li>
        <li><a href="/profile">Profile</a></li>
    </ul>
    """

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)

