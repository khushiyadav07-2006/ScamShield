
function selectScanner(type) {

    const title = document.getElementById("scanner-title");
    const description = document.getElementById("scanner-description");
    const input = document.getElementById("scanInput");
    const form = document.getElementById("scanForm");
    const notice = document.getElementById("scanNotice");

    if (type === "url") {

        title.innerText = "Website URL Scanner";
        description.innerText = "Enter a website URL to check.";
        input.placeholder = "Example: https://example.com";
        input.name = "url";
        form.action = "/check-url";

    }

    else if (type === "message") {

        title.innerText = "SMS & Message Scanner";
        description.innerText = "Paste a suspicious SMS or message.";
        input.placeholder = "Paste your message here...";
        input.name = "message";
        form.action = "/check-message";

    }

    else if (type === "email") {

        title.innerText = "Email Scanner";
        description.innerText = "Paste the email subject and content.";
        input.placeholder = "Paste your email here...";
        input.name = "email";
        form.action = "/check-email";

    }

    form.method = "POST";
    notice.innerText = "Enter content and click Analyze Now.";

    document.getElementById("scanner").scrollIntoView({
        behavior: "smooth"
    });
}


// Form validation
document.getElementById("scanForm").addEventListener("submit", function(event) {

    const input = document.getElementById("scanInput");

    if (input.value.trim() === "") {
        event.preventDefault();
        alert("Please enter something to analyze.");
    }

});
